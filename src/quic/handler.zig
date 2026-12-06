const std = @import("std");
const types = @import("types.zig");
const packet = @import("packet.zig");
const frame = @import("frame.zig");
const connection = @import("connection.zig");
pub const connection_pool = @import("connection_pool.zig");
const stream = @import("stream.zig");
const recovery = @import("recovery.zig");
const congestion = @import("congestion.zig");
const crypto = @import("crypto.zig");
const http3 = @import("../protocol/http3.zig");
const metrics_mw = @import("../middleware/metrics_mw.zig");
const build_options = @import("build_options");
const test_utils = @import("test_utils.zig");
const tls = @import("../tls/provider.zig");

/// Maximum additional ACK ranges (beyond the first range) a single ACK
/// frame may emit. Sized to comfortably cover the 64-bit receive
/// bitmap's worst case (32 interleaved ack/gap pairs) without
/// over-allocating on the stack for the common single-range case.
const MAX_ACK_RANGES: usize = 32;

/// Scratch buffer size for in-place packet decryption. A received datagram
/// is delivered into at most a 16 KiB recv buffer (RECV_BUF_SIZE on the
/// native io_uring backend; 2 KiB on the poll backend), so a single packet
/// can never exceed this. The previous 64 KiB buffer reserved 4x the stack
/// per received packet for no benefit; 16 KiB covers the maximum deliverable
/// datagram. Oversized packets are rejected by the length guards below.
const MAX_DATAGRAM_DECRYPT: usize = 16 * 1024;

/// QUIC packet handler
///
/// Processes incoming QUIC datagrams and produces responses.

pub const Error = error{
    InvalidPacket,
    ConnectionNotFound,
    HandshakeFailed,
    ProtocolError,
    OutOfMemory,
    DecryptionFailed,
};

/// Result of processing a packet
pub const ProcessResult = struct {
    /// Response data to send (if any)
    response: ?[]const u8 = null,
    /// Connection that handled the packet
    conn: ?*connection.Connection = null,
    /// New connection was created
    new_connection: bool = false,
    /// Connection should be closed
    close_connection: bool = false,
    /// HTTP/3 events generated (headers received, data received, etc.)
    http3_events: []http3.Event = &.{},
    /// Stream ids the peer reset (RESET_STREAM / STOP_SENDING) in this packet.
    /// Surfaced so the server can release a per-stream WASM filter park (E2b)
    /// on a reset stream, the H3 analog of H2 RST_STREAM -> cancelForStream.
    /// Points into Connection-owned storage; valid until the next packet.
    reset_streams: []const u64 = &.{},
};

/// Server-wide QUIC metrics
pub const metrics = @import("metrics.zig");

/// QUIC Handler for processing packets
pub const Handler = struct {
    allocator: std.mem.Allocator,
    pool: connection_pool.ConnectionPool,
    /// Buffer for building outgoing UDP datagrams. Sized to fit a coalesced
    /// Initial + Handshake flight with a typical TLS 1.3 cert chain
    /// (ServerHello ~120B, EE+Cert+CertVerify+Finished ~2-3 KiB).
    response_buffer: [16 * 1024]u8 = undefined,
    /// Is this a server handler?
    is_server: bool,
    /// Server-wide metrics
    server_metrics: metrics.ServerMetrics = .{},
    /// TLS provider used to bootstrap a TLS session for each new QUIC
    /// connection (server: handshake processing, key derivation). Null
    /// when TLS is disabled at build time or no cert was configured.
    tls_provider: ?*tls.Provider = null,

    pub fn init(allocator: std.mem.Allocator, is_server: bool, max_connections: usize) Handler {
        return .{
            .allocator = allocator,
            .pool = connection_pool.ConnectionPool.init(allocator, is_server, max_connections),
            .is_server = is_server,
        };
    }

    /// Wire a TLS provider into the handler. Must be called before the
    /// first incoming Initial packet for h3 to work — otherwise
    /// connection.tls_session stays null and no TLS handshake runs.
    pub fn setTlsProvider(self: *Handler, provider: *tls.Provider) void {
        self.tls_provider = provider;
    }

    /// Get server-wide metrics
    pub fn getMetrics(self: *const Handler) *const metrics.ServerMetrics {
        return &self.server_metrics;
    }

    pub fn deinit(self: *Handler) void {
        self.pool.deinit();
    }

    /// Process an incoming QUIC datagram
    pub fn processPacket(
        self: *Handler,
        data: []const u8,
        peer_addr: connection_pool.SockAddrStorage,
    ) Error!ProcessResult {
        var result = ProcessResult{};

        // KNOWN LIMITATION (follow-up): coalesced packets. RFC 9000 §12.2
        // permits multiple QUIC packets in one UDP datagram (e.g.
        // Initial+Handshake, Initial+0-RTT). We process only the first packet
        // here; `parse_result.consumed` is not used to iterate the remaining
        // datagram, and `packet.parseHeader` currently treats payload_length
        // as extending to the end of the datagram rather than honoring the
        // long-header Length field. Supporting coalescing requires teaching
        // the parser to delimit each packet by its Length field and looping
        // over the datagram before building one response flight. Deferred
        // because it changes core handshake packet handling and needs a real
        // QUIC client to validate.

        // Parse packet header
        const parse_result = packet.parseHeader(data, connection.OUR_CID_LEN);
        if (parse_result.state != .complete) {
            return Error.InvalidPacket;
        }

        const header = parse_result.header orelse return Error.InvalidPacket;

        // Find or create connection
        var conn: *connection.Connection = undefined;
        // Note: we'll clear pending h3 events on the connection as soon as
        // we have one in hand (after the long/short header dispatch below).
        // This avoids returning stale events from a previous packet when
        // the current packet is a duplicate that processStreamFrame
        // early-returns on.

        // Helper: reset per-packet h3 scratch state on the connection
        // so this packet only ever sees events and header storage
        // generated by its own frames. Clears the events list AND the
        // Stack's per-packet `header_count` cursor — the latter is
        // where `copyHeaders` packs decoded request headers, and it
        // must reset between packets so the next packet's parsing
        // starts at offset 0 without clobbering any live slice held
        // by the previous packet's now-dispatched events.
        const clearEvents = struct {
            fn call(c: *connection.Connection) void {
                // Drop any peer stream resets recorded for the previous packet
                // (surfaced to the server for per-stream WASM park release, E2b)
                // so this packet only ever reports resets from its own frames.
                c.clearResetStreams();
                if (c.http3_stack) |*stack| {
                    stack.events.clearRetainingCapacity();
                    stack.resetPerPacketScratch();
                }
            }
        }.call;

        switch (header) {
            .long => |long| {
                // Try to find by DCID first
                if (self.pool.findByCid(long.dcid)) |c| {
                    conn = c;
                } else if (long.packet_type == .initial and self.is_server) {
                    // RFC 9000 §14.1: discard an Initial carried in a UDP
                    // datagram smaller than 1200 bytes. This forces a client
                    // to send at least 1200 bytes before we run TLS and emit
                    // a multi-KB server flight, which (with the
                    // anti-amplification cap below) prevents a spoofed-source
                    // reflection/amplification DoS.
                    if (data.len < 1200) return Error.InvalidPacket;
                    // Create new connection for Initial packet
                    conn = self.pool.createConnection(long.dcid, peer_addr) catch |err| {
                        return switch (err) {
                            connection_pool.Error.OutOfMemory => Error.OutOfMemory,
                            else => Error.ConnectionNotFound,
                        };
                    };
                    // Bootstrap the TLS session so the QUIC TLS handshake
                    // can produce a server flight. Without this the
                    // connection would have no tls_session and TLS would
                    // never run, so the server would only ever ack.
                    if (self.tls_provider) |provider| {
                        conn.initTls(provider) catch |err| {
                            std.log.warn("h3: initTls failed: {}", .{err});
                            return Error.HandshakeFailed;
                        };
                    }
                    result.new_connection = true;
                    // Record new QUIC connection attempt
                    metrics_mw.getStore().recordQuicConnectionAttempt();
                } else {
                    return Error.ConnectionNotFound;
                }

                clearEvents(conn);
                // Anti-amplification: count bytes received from the peer.
                conn.amp_bytes_received +%= data.len;
                // Process based on packet type
                switch (long.packet_type) {
                    .initial => {
                        try self.handleInitialPacket(conn, long, data);
                    },
                    .handshake => {
                        try self.handleHandshakePacket(conn, long, data);
                    },
                    .zero_rtt => {
                        // 0-RTT early data
                        if (conn.crypto_ctx.canAcceptEarlyData()) {
                            try self.handleZeroRttPacket(conn, long, data);
                            result.http3_events = getHttp3Events(conn);
                        }
                        // If early data not accepted, packet is silently dropped
                    },
                    .retry => {
                        // Retry handling (client-side)
                    },
                }
                // Build whatever needs to go on the wire after handling
                // this long-header packet (could be Initial+Handshake
                // flight, Handshake-only, or 1-RTT once handshake is done).
                result.response = try self.buildResponseFlight(conn);
            },
            .short => |short| {
                // Find connection by DCID
                conn = self.pool.findByCid(short.dcid) orelse {
                    return Error.ConnectionNotFound;
                };

                clearEvents(conn);
                conn.amp_bytes_received +%= data.len;
                try self.handleShortPacket(conn, short, data);

                // Collect HTTP/3 events after processing
                result.http3_events = getHttp3Events(conn);

                // Only defer the ACK when a request_ready event will
                // trigger an immediate response (piggybacks the ACK onto
                // the response STREAM packet). For non-request events
                // like SETTINGS, no response is sent, so the ACK must
                // go out now via buildResponseFlight.
                const has_request_ready = blk: {
                    for (result.http3_events) |ev| {
                        if (ev == .request_ready) break :blk true;
                    }
                    break :blk false;
                };
                if (!has_request_ready) {
                    result.response = try self.buildResponseFlight(conn);
                }
            },
        }

        result.conn = conn;
        result.close_connection = !conn.isAlive();
        // Surface any peer stream resets recorded while processing this packet's
        // frames so the server can release a per-stream WASM filter park (E2b).
        result.reset_streams = conn.resetStreams();

        // Record packet received
        metrics_mw.getStore().recordQuicPackets(0, 1, 0);

        return result;
    }

    fn handleInitialPacket(
        self: *Handler,
        conn: *connection.Connection,
        header: packet.LongHeader,
        data: []const u8,
    ) Error!void {
        _ = self;

        // Adopt the peer's SCID only from the first client Initial
        // (RFC 9000 §7.2). Subsequent Initials (retransmissions) must
        // not overwrite the already-established peer CID.
        if (header.scid.len > 0 and !conn.peer_cid_set) {
            conn.peer_cid = header.scid;
            conn.peer_cid_set = true;
        }

        // Get Initial keys for decryption
        const keys_opt: ?crypto.Keys = if (conn.is_server)
            conn.crypto_ctx.initial.client // Decrypt with client's key
        else
            conn.crypto_ctx.initial.server; // Decrypt with server's key
        const keys = keys_opt orelse return Error.HandshakeFailed;

        // Decrypt and process Initial packet
        try processEncryptedPacket(conn, &keys, header, data, types.PacketNumberSpace.initial);

        // Transition state
        if (conn.state == .initial) {
            conn.state = .handshaking;
        }

        // Advance TLS handshake if session exists
        if (conn.tls_session != null) {
            const handshake_complete = conn.advanceTlsHandshake() catch false;
            if (handshake_complete) {
                conn.onHandshakeComplete();
                // Record handshake completion in global metrics
                metrics_mw.getStore().recordQuicHandshakeComplete(conn.conn_metrics.handshakeLatencyMs());
            }
        }
    }

    fn handleHandshakePacket(
        self: *Handler,
        conn: *connection.Connection,
        header: packet.LongHeader,
        data: []const u8,
    ) Error!void {
        _ = self;

        // Get Handshake keys for decryption
        const keys_opt: ?crypto.Keys = if (conn.is_server)
            conn.crypto_ctx.handshake.client
        else
            conn.crypto_ctx.handshake.server;
        const keys = keys_opt orelse {
            // No handshake keys yet — expected very early in handshake
            return Error.HandshakeFailed;
        };

        // Decrypt and process Handshake packet
        try processEncryptedPacket(conn, &keys, header, data, types.PacketNumberSpace.handshake);

        // RFC 9000 §8.1: a server validates the peer's address upon receiving
        // a Handshake packet (the peer must have decrypted our Initial to
        // produce it). Lift the anti-amplification cap.
        if (conn.is_server) conn.address_validated = true;

        // Advance TLS handshake
        if (conn.tls_session != null) {
            const handshake_complete = conn.advanceTlsHandshake() catch false;
            if (handshake_complete and conn.state == .handshaking) {
                conn.onHandshakeComplete();
                // Record handshake completion in global metrics
                metrics_mw.getStore().recordQuicHandshakeComplete(conn.conn_metrics.handshakeLatencyMs());
            }
        }
    }

    /// Handle 0-RTT packet (early data)
    fn handleZeroRttPacket(
        self: *Handler,
        conn: *connection.Connection,
        header: packet.LongHeader,
        data: []const u8,
    ) Error!void {
        _ = self;

        // 0-RTT packets are only sent by clients, so server decrypts with client key
        const keys = conn.crypto_ctx.early_data.client orelse {
            return Error.DecryptionFailed;
        };

        // Decrypt and process 0-RTT packet
        // 0-RTT uses the same packet number space as application data
        try processEncryptedPacket(conn, &keys, header, data, types.PacketNumberSpace.application);

        // Mark that we've accepted early data
        conn.early_data_received = true;
    }

    /// Process an encrypted long header packet (Initial or Handshake)
    fn processEncryptedPacket(
        conn: *connection.Connection,
        keys: *const crypto.Keys,
        header: packet.LongHeader,
        data: []const u8,
        pn_space: types.PacketNumberSpace,
    ) Error!void {
        const pn_offset = header.packet_number_offset;
        // RFC 9000 §17.2: Length field covers (Packet Number + Payload).
        // The full Initial/Handshake packet ends at pn_offset + payload_length.
        // Any bytes beyond are coalesced packets or trailing data, NOT part of
        // this packet's AEAD-protected ciphertext.
        const packet_len = pn_offset + header.payload_length;
        if (packet_len > data.len) return Error.InvalidPacket;

        // Copy packet to mutable buffer for decryption
        var decrypt_buf: [MAX_DATAGRAM_DECRYPT]u8 = undefined;
        if (packet_len > decrypt_buf.len) return Error.InvalidPacket;
        @memcpy(decrypt_buf[0..packet_len], data[0..packet_len]);

        // Get largest PN for this space
        const space = conn.getPacketSpace(pn_space);
        const largest_pn = space.largest_received orelse 0;

        // Unprotect the packet
        const unprotect_result = crypto.unprotectPacket(
            keys,
            largest_pn,
            pn_offset,
            &decrypt_buf,
            packet_len,
        ) catch return Error.InvalidPacket;

        // RFC 9000 §17.2: the two reserved bits (0x0c) of a long-header packet
        // must be zero once header protection is removed. A non-zero value is a
        // PROTOCOL_VIOLATION.
        if (decrypt_buf[0] & 0x0c != 0) {
            conn.close(.protocol_violation, "reserved bits set in long header");
            return;
        }

        // Dedupe: if we've already processed this packet number, just
        // mark it as received again (so the ACK still goes out) and
        // return. Reprocessing a duplicate would re-emit application
        // events and trigger duplicate responses on h3 streams.
        if (space.isDuplicate(unprotect_result.pn)) {
            space.ack_needed = true;
            return;
        }

        // Record packet received
        space.onPacketReceived(unprotect_result.pn);

        // Parse and process frames from decrypted payload
        const payload = decrypt_buf[unprotect_result.header_len .. unprotect_result.header_len + unprotect_result.payload_len];
        try processCryptoFrames(conn, payload, pn_space);
    }

    /// Process CRYPTO frames from Initial/Handshake packets.
    ///
    /// CRYPTO frames within a packet may arrive out of offset order
    /// (curl/ngtcp2 deliberately fragments and reorders for interop testing).
    /// We feed them through the connection's per-level reassembly buffer,
    /// which only emits contiguous prefixes to TLS — that lets OpenSSL parse
    /// the handshake messages correctly.
    fn processCryptoFrames(conn: *connection.Connection, payload: []const u8, space: types.PacketNumberSpace) Error!void {
        var offset: usize = 0;

        while (offset < payload.len) {
            const result = frame.parseFrame(payload[offset..]) catch {
                // A malformed or truncated frame is a FRAME_ENCODING_ERROR
                // (RFC 9000 §12.4).
                conn.close(.frame_encoding_error, "malformed frame in handshake");
                return;
            };
            offset += result.consumed;

            switch (result.frame) {
                .padding => {}, // Ignore padding
                .ping => {}, // PING just triggers ACK
                .ack => |ack| {
                    conn.processAckFrame(ack, space);
                },
                .crypto => |crypto_frame| {
                    // Hand the (offset, bytes) tuple to the connection's
                    // per-level reassembly buffer; it will feed any new
                    // contiguous prefix to TLS via feedCryptoData.
                    conn.ingestCryptoFrame(space, crypto_frame.offset, crypto_frame.data) catch |err| {
                        if (err == connection.Error.CryptoBufferExceeded) {
                            conn.close(.crypto_buffer_exceeded, "CRYPTO data past reassembly limit");
                            return;
                        }
                        std.log.debug("QUIC crypto reassembly failed: {}", .{err});
                    };
                },
                .connection_close => |close_frame| {
                    conn.processConnectionClose(close_frame.error_code, close_frame.reason_phrase);
                },
                .unknown => {
                    // RFC 9000 §12.4: an unknown frame type is a FRAME_ENCODING_ERROR.
                    conn.close(.frame_encoding_error, "unknown frame type in handshake");
                    return;
                },
                else => {
                    // RFC 9000 §12.4 / §17.2: Initial and Handshake packets may
                    // carry only CRYPTO, ACK, PING, PADDING, and CONNECTION_CLOSE
                    // frames. Any other frame type (STREAM, PATH_CHALLENGE,
                    // DATA_BLOCKED, ...) is a PROTOCOL_VIOLATION.
                    conn.close(.protocol_violation, "frame not permitted in handshake packet");
                    return;
                },
            }
        }
    }

    fn handleShortPacket(
        self: *Handler,
        conn: *connection.Connection,
        header: packet.ShortHeader,
        data: []const u8,
    ) Error!void {
        _ = self;

        // Connection must be in connected state — clients can race their
        // 1-RTT data ahead of our handshake completion. Drop silently so
        // they retransmit; we'll process it once handshake_complete fires.
        if (conn.state != .connected) {
            return;
        }

        // Get application keys for decryption. The key_phase bit in
        // the short header (after HP removal) determines which key set
        // to use. For now we use the current keys; if the key_phase
        // doesn't match, we note it for future key-update support but
        // still try the current keys (most peers won't rotate during
        // a short benchmark). Full key rotation (RFC 9001 §6) is a
        // follow-up that requires computing next_application_keys via
        // HKDF-Expand-Label("quic ku", ...).
        const keys_opt: ?crypto.Keys = if (conn.is_server)
            conn.crypto_ctx.application.client // Decrypt with client's key
        else
            conn.crypto_ctx.application.server; // Decrypt with server's key
        const keys = keys_opt orelse return Error.HandshakeFailed;

        // Calculate packet number offset
        // Short header: flags (1) + DCID (variable)
        const pn_offset = 1 + header.dcid.len;

        // Copy packet to mutable buffer for decryption
        var decrypt_buf: [MAX_DATAGRAM_DECRYPT]u8 = undefined;
        if (data.len > decrypt_buf.len) return Error.InvalidPacket;
        @memcpy(decrypt_buf[0..data.len], data);

        // Unprotect the packet (removes header protection and decrypts).
        // After HP removal, the key_phase bit is in the clear and we
        // could select the correct key set. Currently we always try the
        // current keys; a key_phase mismatch means the peer rotated
        // and we'd need next_keys to decrypt. We log this as a debug
        // event rather than erroring hard.
        const largest_pn = conn.application_space.largest_received orelse 0;
        const unprotect_result = crypto.unprotectPacket(
            &keys,
            largest_pn,
            pn_offset,
            &decrypt_buf,
            data.len,
        ) catch {
            std.log.err("h3 decrypt FAILED: data_len={} pn_offset={} largest_pn={}", .{
                data.len, pn_offset, largest_pn,
            });
            return;
        };

        // RFC 9000 §17.3.1: the reserved bits (0x18) of a short-header packet
        // must be zero once header protection is removed. A non-zero value is a
        // PROTOCOL_VIOLATION.
        if (decrypt_buf[0] & 0x18 != 0) {
            conn.close(.protocol_violation, "reserved bits set in short header");
            return;
        }

        // Dedupe: drop duplicates after marking ack_needed so the
        // retransmit still gets ACKed but doesn't fire HTTP/3 events
        // for a stream we already responded to.
        if (conn.application_space.isDuplicate(unprotect_result.pn)) {
            conn.application_space.ack_needed = true;
            return;
        }

        // Record packet received
        conn.application_space.onPacketReceived(unprotect_result.pn);

        // Parse and process frames from decrypted payload
        const payload = decrypt_buf[unprotect_result.header_len .. unprotect_result.header_len + unprotect_result.payload_len];
        try processFrames(conn, payload);
    }

    /// Process all frames in a decrypted packet payload
    fn processFrames(conn: *connection.Connection, payload: []const u8) Error!void {
        // RFC 9000 §12.4: a packet that contains no frames is a connection
        // error of type PROTOCOL_VIOLATION. Detection-then-close (not an
        // error return) lets the caller's send path emit the CONNECTION_CLOSE.
        if (payload.len == 0) {
            conn.close(.protocol_violation, "packet with no frames");
            return;
        }

        var offset: usize = 0;

        while (offset < payload.len) {
            const result = frame.parseFrame(payload[offset..]) catch {
                // A malformed or truncated frame is a FRAME_ENCODING_ERROR
                // (RFC 9000 §12.4).
                conn.close(.frame_encoding_error, "malformed frame");
                return;
            };
            offset += result.consumed;

            switch (result.frame) {
                .padding => {}, // Ignore padding
                .ping => {}, // PING just triggers ACK
                .ack => |ack| {
                    conn.processAckFrame(ack, types.PacketNumberSpace.application);
                },
                .stream => |stream_frame| {
                    try processStreamFrame(conn, stream_frame);
                    if (conn.state == .closing) return;
                },
                .max_data => |max_data| {
                    conn.processMaxDataFrame(max_data.maximum_data);
                },
                .max_stream_data => |max_stream_data| {
                    const sid = max_stream_data.stream_id;
                    // RFC 9000 §19.10: MAX_STREAM_DATA grants us send credit, so
                    // it is illegal for a receive-only stream (client-initiated
                    // unidirectional, id % 4 == 2), or for a server-initiated
                    // stream we never created: STREAM_STATE_ERROR.
                    if (sid % 4 == 2 or (sid % 2 == 1 and conn.getStream(sid) == null)) {
                        conn.close(.stream_state_error, "MAX_STREAM_DATA for a receive-only or uncreated stream");
                        return;
                    }
                    if (conn.getStream(sid)) |s| {
                        s.updateSendLimit(max_stream_data.maximum_stream_data);
                    }
                },
                .max_streams => |max_streams| {
                    // RFC 9000 §19.11: a Maximum Streams value above 2^60 is
                    // invalid (it exceeds the encodable stream-ID space).
                    if (max_streams.maximum_streams > (@as(u64, 1) << 60)) {
                        conn.close(.frame_encoding_error, "MAX_STREAMS limit too large");
                        return;
                    }
                    // Update stream limits
                    if (conn.stream_manager) |*mgr| {
                        if (max_streams.bidirectional) {
                            mgr.max_streams_bidi_local = max_streams.maximum_streams;
                        } else {
                            mgr.max_streams_uni_local = max_streams.maximum_streams;
                        }
                    }
                },
                .connection_close => |close_frame| {
                    conn.processConnectionClose(close_frame.error_code, close_frame.reason_phrase);
                },
                .handshake_done => {
                    // RFC 9000 §19.20: HANDSHAKE_DONE is sent only by the
                    // server. A server that receives one has a misbehaving
                    // peer: PROTOCOL_VIOLATION. A client acts on it.
                    if (conn.is_server) {
                        conn.close(.protocol_violation, "HANDSHAKE_DONE from client");
                        return;
                    }
                    conn.onHandshakeComplete();
                },
                .reset_stream => |reset| {
                    // RFC 9000 §19.4: RESET_STREAM for a send-only stream (a
                    // server-initiated unidirectional stream, id % 4 == 3, which
                    // the client cannot write) is a STREAM_STATE_ERROR.
                    if (reset.stream_id % 4 == 3) {
                        conn.close(.stream_state_error, "RESET_STREAM for a send-only stream");
                        return;
                    }
                    // Surface the reset so a WASM filter parked on this stream
                    // (E2b) is released; the host_call table no-ops when nothing
                    // is parked on it.
                    conn.recordResetStream(reset.stream_id);
                    if (conn.getStream(reset.stream_id)) |s| {
                        s.onReset(reset.final_size) catch |err| {
                            std.log.debug("QUIC stream reset failed: {}", .{err});
                        };
                    }
                },
                .stop_sending => |stop| {
                    // RFC 9000 §19.5: STOP_SENDING for a locally-initiated
                    // (server) stream that was never created is a
                    // STREAM_STATE_ERROR.
                    if (stop.stream_id % 2 == 1 and conn.getStream(stop.stream_id) == null) {
                        conn.close(.stream_state_error, "STOP_SENDING for an uncreated stream");
                        return;
                    }
                    // Peer asked us to stop sending: treat like a reset for park
                    // release (the response we'd resume into is unwanted).
                    conn.recordResetStream(stop.stream_id);
                    if (conn.getStream(stop.stream_id)) |s| {
                        s.reset(stop.application_error_code);
                    }
                },
                .path_challenge => |challenge| {
                    // Queue PATH_RESPONSE with same data
                    conn.queuePathResponse(challenge.data);
                },
                .path_response => |response_frame| {
                    // Validate path response against pending challenge
                    conn.validatePathResponse(response_frame.data);
                },
                .new_connection_id => |new_cid| {
                    // RFC 9000 §19.15: a zero-length connection ID, or a
                    // Retire Prior To greater than the Sequence Number, is a
                    // FRAME_ENCODING_ERROR.
                    if (new_cid.connection_id.len == 0 or
                        new_cid.retire_prior_to > new_cid.sequence_number)
                    {
                        conn.close(.frame_encoding_error, "invalid NEW_CONNECTION_ID");
                        return;
                    }
                    conn.addPeerConnectionId(new_cid);
                },
                .retire_connection_id => |retire| {
                    // RFC 9000 §19.16: a sequence number greater than any we
                    // have issued (our_cid_seq is the highest issued) refers to
                    // a connection ID that never existed: PROTOCOL_VIOLATION.
                    if (retire.sequence_number > conn.our_cid_seq) {
                        conn.close(.protocol_violation, "RETIRE_CONNECTION_ID for an unissued sequence number");
                        return;
                    }
                    conn.retireConnectionId(retire.sequence_number);
                },
                .new_token => {
                    // RFC 9000 §19.7: NEW_TOKEN is sent only by servers.
                    // Receiving one as a server is a PROTOCOL_VIOLATION.
                    conn.close(.protocol_violation, "NEW_TOKEN from client");
                    return;
                },
                .streams_blocked => |sb| {
                    // RFC 9000 §19.14: a Maximum Streams value above 2^60 is
                    // invalid (FRAME_ENCODING_ERROR is a permitted response).
                    if (sb.maximum_streams > (@as(u64, 1) << 60)) {
                        conn.close(.frame_encoding_error, "STREAMS_BLOCKED limit too large");
                        return;
                    }
                },
                .unknown => {
                    // RFC 9000 §12.4: an unknown frame type is a
                    // FRAME_ENCODING_ERROR.
                    conn.close(.frame_encoding_error, "unknown frame type");
                    return;
                },
                else => {}, // DATA_BLOCKED / STREAM_DATA_BLOCKED / CRYPTO: no action
            }
        }
    }

    /// Process a STREAM frame
    fn processStreamFrame(conn: *connection.Connection, stream_frame: frame.StreamFrame) Error!void {
        // RFC 9000 §19.8: receiving a STREAM frame for a server-initiated stream
        // is a STREAM_STATE_ERROR. A server-initiated unidirectional stream
        // (id % 4 == 3) is send-only for us, and a server-initiated bidi stream
        // (id % 4 == 1) is one we would have had to open ourselves; swerver
        // opens neither, so any odd (server-initiated) stream id is illegal here.
        if (stream_frame.stream_id % 2 == 1) {
            conn.close(.stream_state_error, "STREAM frame on a server-initiated stream");
            return;
        }

        // ---- Fast path: single-frame GET with FIN ----
        //
        // For the overwhelmingly common case — a new peer-initiated bidi
        // stream (client GET) that fits entirely in one STREAM frame with
        // FIN — bypass Stream creation, recv_buffer management, and the
        // reassembly machinery entirely. Parse h3 frames directly on the
        // decrypted STREAM frame bytes and let the Stack emit a
        // RequestReadyEvent inline. This is the h3 throughput fast path
        // and carries the bulk of real-world h3 GET traffic.
        //
        // Shape: new stream ID, client-initiated bidi (id % 4 == 0),
        // offset 0, FIN set.
        const is_client_bidi = (stream_frame.stream_id % 4 == 0);
        if (is_client_bidi and stream_frame.offset == 0 and stream_frame.fin) {
            const is_new = if (conn.stream_manager) |*mgr|
                mgr.getStream(stream_frame.stream_id) == null
            else
                true;

            if (is_new) {
                // Track for MAX_STREAMS
                conn.onPeerBidiStreamOpened();

                // Credit connection flow control
                conn.flow_control.onDataReceived(stream_frame.data.len) catch {
                    return Error.ProtocolError;
                };

                // Feed directly to h3 stack — no Stream object needed.
                // The data slice points into the decrypted packet buffer,
                // which is a frame local to handleShortPacket and is gone
                // before events are dispatched. The Stack copies any DATA
                // payload into its own per-packet body_storage, so the
                // emitted RequestReadyEvent.body does not alias this slice.
                _ = conn.processHttp3Stream(
                    stream_frame.stream_id,
                    stream_frame.data,
                    true, // FIN
                ) catch |err| {
                    std.log.debug("HTTP/3 fast-path failed: stream={} err={}", .{ stream_frame.stream_id, err });
                };
                return;
            }
        }

        // ---- Slow path: reassembly needed ----
        //
        // Multi-frame, out-of-order, or body-bearing requests go through
        // the full Stream.receive → reassemble → Stack.ingest pipeline.

        // Check if this is a NEW peer-initiated bidi stream.
        const is_new = if (conn.stream_manager) |*mgr|
            mgr.getStream(stream_frame.stream_id) == null
        else
            false;

        // Get or create the stream
        const s = conn.getOrCreateStream(stream_frame.stream_id) catch |err| {
            return switch (err) {
                error.OutOfMemory => Error.OutOfMemory,
                error.StreamLimitExceeded => Error.ProtocolError,
                error.InvalidState, error.ConnectionClosed => Error.ProtocolError,
                else => Error.ProtocolError,
            };
        };

        // Track new peer-initiated bidi streams for MAX_STREAMS.
        if (is_new and is_client_bidi) {
            conn.onPeerBidiStreamOpened();
        }

        // Snapshot recv_offset so we can credit connection-level flow
        // control for just the newly-in-order bytes this frame added.
        const recv_offset_before = s.recv_offset;

        // Deliver data to the Stream. This reassembles out-of-order
        // STREAM frames into `recv_buffer.items` and advances
        // `recv_offset` by the contiguous progress the frame enabled.
        s.receive(stream_frame.offset, stream_frame.data, stream_frame.fin) catch |err| switch (err) {
            stream.Error.FlowControlError => return Error.ProtocolError,
            stream.Error.FinalSizeError => return Error.ProtocolError,
            stream.Error.InvalidStreamState => return Error.ProtocolError,
            stream.Error.OutOfMemory => return Error.OutOfMemory,
            else => return Error.ProtocolError,
        };

        // Credit connection flow control by the in-order bytes that
        // actually landed (possibly zero for a pure out-of-order
        // frame). Zero progress with no FIN → nothing more to do; the
        // Stack will see the bytes once an earlier hole is filled.
        const new_bytes = s.recv_offset - recv_offset_before;
        if (new_bytes > 0) {
            conn.flow_control.onDataReceived(new_bytes) catch {
                return Error.ProtocolError;
            };
        }

        // Pull the in-order contiguous bytes from the Stream and hand
        // them to the HTTP/3 stack. Feeding reassembled in-order bytes
        // (instead of raw `stream_frame.data`) ensures h3 frames
        // that span multiple QUIC STREAM frames are now correctly
        // reassembled, and out-of-order STREAM frames never feed the
        // h3 parser out of order.
        //
        // We intentionally do NOT call `s.consumeRead(result.consumed)`
        // here. The Stream's `recv_buffer.items` slice is what the
        // Stack just parsed; `RequestReadyEvent.body` (emitted by
        // defer-until-FIN `processRequestStream`) points directly into
        // those bytes. A full-consume path in `consumeRead` calls
        // `clearRetainingCapacity` which is safe (it leaves the
        // backing storage intact) — but a partial-consume path does a
        // `copyForwards` memmove that WOULD corrupt the body slice
        // before `Server.handleDatagram` gets to dispatch it. The
        // dispatch path calls `conn.clearH3RequestStream(stream_id)`
        // after running the handler; that's where the buffer is
        // reclaimed, not here.
        const contiguous = s.read();
        if (contiguous.len == 0 and !stream_frame.fin) return;

        const fin_now = s.recv_fin_offset != null and s.recv_offset >= s.recv_fin_offset.?;
        _ = conn.processHttp3Stream(stream_frame.stream_id, contiguous, fin_now) catch return;
    }

    /// Get pending HTTP/3 events from the connection
    fn getHttp3Events(conn: *connection.Connection) []http3.Event {
        if (conn.http3_stack) |*stack| {
            return stack.events.items;
        }
        return &.{};
    }

    /// Build whatever needs to go on the wire right now for `conn`. Called
    /// after every processPacket invocation. Coalesces an Initial, a
    /// Handshake, and a 1-RTT packet into a single UDP datagram (RFC 9000
    /// §12.2) — emitting only the levels that have something to say:
    ///
    ///   - Initial: pending CRYPTO bytes (server's ServerHello), or an ACK
    ///     for a received Initial. Skipped once the connection enters the
    ///     handshake phase and Initial keys are dropped.
    ///   - Handshake: pending CRYPTO bytes (server's EE+Cert+CertVerify+
    ///     Finished), or an ACK for a received Handshake.
    ///   - 1-RTT: HANDSHAKE_DONE (once on the first 1-RTT we send), an
    ///     ACK for a received 1-RTT, plus any pending HTTP/3 stream data.
    ///
    /// Returns an empty slice if there's nothing to send.
    fn buildResponseFlight(self: *Handler, conn: *connection.Connection) Error![]const u8 {
        var offset: usize = 0;

        // Anti-amplification (RFC 9000 §8.1): until the peer's address is
        // validated, a server must not send more than 3× the bytes received.
        // We gate the whole flight here; if we're already at the budget, send
        // nothing until the peer sends more (its retransmits/ACKs grow the
        // budget, and a Handshake packet lifts the cap entirely). Strict
        // per-packet fragmentation to stay exactly within 3× is a follow-up
        // (CRYPTO-flight fragmentation); the residual overage is bounded by a
        // single flight, and the 1200-byte minimum-Initial rule keeps the
        // factor small.
        const amp_cap_active = conn.is_server and !conn.address_validated;
        if (amp_cap_active and conn.amp_bytes_sent >= conn.amp_bytes_received *| 3) {
            return &.{};
        }

        // What will we end up emitting? We need to know in advance to
        // decide whether the Initial datagram-padding requirement still
        // applies (it only does until the handshake completes).
        const initial_keys_opt: ?crypto.Keys = conn.crypto_ctx.initial.server;
        const handshake_keys_opt: ?crypto.Keys = conn.crypto_ctx.handshake.server;
        const application_keys_opt: ?crypto.Keys = conn.crypto_ctx.application.server;

        // ---- CONNECTION_CLOSE (RFC 9000 §10.2) ----
        // A protocol error moved us into the closing state. Emit a single
        // CONNECTION_CLOSE at the highest encryption level the peer can read,
        // then send nothing else. `close_sent` keeps us from re-emitting it on
        // every later datagram while the connection lingers (the pool reaps it
        // on the idle timer). Level selection: 1-RTT once the handshake is
        // confirmed, otherwise Initial (the client can always read Initial
        // before confirmation), falling back to Handshake.
        if (conn.state == .closing and !conn.close_sent) {
            const close_payload = ClosePayload{
                .error_code = @intFromEnum(conn.close_error orelse types.TransportError.no_error),
                .is_app = conn.close_is_app,
                .reason = conn.close_reason orelse "",
            };
            if (application_keys_opt != null and conn.handshake_done_sent) {
                const built = try buildShortPacket(self.response_buffer[offset..], .{
                    .conn = conn,
                    .keys = &application_keys_opt.?,
                    .close = close_payload,
                });
                offset += built.bytes_written;
            } else if (initial_keys_opt != null) {
                const built = try buildHandshakePacket(self.response_buffer[offset..], .{
                    .packet_type = .initial,
                    .conn = conn,
                    .crypto_data = &.{},
                    .keys = &initial_keys_opt.?,
                    .pad_datagram_to = 0,
                    .datagram_bytes_so_far = offset,
                    .ack_largest = null,
                    .close = close_payload,
                });
                offset += built.bytes_written;
            } else if (handshake_keys_opt != null) {
                const built = try buildHandshakePacket(self.response_buffer[offset..], .{
                    .packet_type = .handshake,
                    .conn = conn,
                    .crypto_data = &.{},
                    .keys = &handshake_keys_opt.?,
                    .pad_datagram_to = 0,
                    .datagram_bytes_so_far = offset,
                    .ack_largest = null,
                    .close = close_payload,
                });
                offset += built.bytes_written;
            }
            conn.close_sent = true;
            return self.response_buffer[0..offset];
        }

        const initial_crypto = if (initial_keys_opt != null) conn.getPendingCryptoData(types.PacketNumberSpace.initial) else &.{};
        const handshake_crypto = if (handshake_keys_opt != null) conn.getPendingCryptoData(types.PacketNumberSpace.handshake) else &.{};

        const want_initial = initial_keys_opt != null and (initial_crypto.len > 0 or conn.initial_space.ack_needed);
        const want_handshake = handshake_keys_opt != null and (handshake_crypto.len > 0 or conn.handshake_space.ack_needed);
        const want_one_rtt = application_keys_opt != null and conn.state == .connected and
            (conn.application_space.ack_needed or !conn.handshake_done_sent or
            conn.has1RttPayloadPending() or conn.needsMaxData() or
            conn.getStreamNeedingFlowControl() != null or conn.hasPendingPathResponse() or
            conn.needsMaxStreamsBidi());

        // Pre-handshake datagrams must be padded to 1200 bytes (RFC 9000
        // §14.1). After handshake-complete this no longer applies.
        const need_pad_to_1200 = !conn.handshake_done_sent;

        // ---- Initial packet ----
        if (want_initial) {
            const built = try buildHandshakePacket(
                self.response_buffer[offset..],
                .{
                    .packet_type = .initial,
                    .conn = conn,
                    .crypto_data = initial_crypto,
                    .keys = &initial_keys_opt.?,
                    // Only request 1200-byte padding from the *last* long-
                    // header packet in the coalesced flight; otherwise inner
                    // packets blow past their length field.
                    .pad_datagram_to = if (need_pad_to_1200 and !want_handshake and !want_one_rtt) 1200 else 0,
                    .datagram_bytes_so_far = offset,
                    .ack_largest = if (conn.initial_space.ack_needed) conn.initial_space.largest_received else null,
                },
            );
            offset += built.bytes_written;
            if (initial_crypto.len > 0) {
                conn.consumePendingCryptoData(types.PacketNumberSpace.initial, initial_crypto.len);
            }
            conn.initial_space.ack_needed = false;
        }

        // ---- Handshake packet ----
        if (want_handshake) {
            const built = try buildHandshakePacket(
                self.response_buffer[offset..],
                .{
                    .packet_type = .handshake,
                    .conn = conn,
                    .crypto_data = handshake_crypto,
                    .keys = &handshake_keys_opt.?,
                    .pad_datagram_to = if (need_pad_to_1200 and !want_one_rtt) 1200 else 0,
                    .datagram_bytes_so_far = offset,
                    .ack_largest = if (conn.handshake_space.ack_needed) conn.handshake_space.largest_received else null,
                },
            );
            offset += built.bytes_written;
            if (handshake_crypto.len > 0) {
                conn.consumePendingCryptoData(types.PacketNumberSpace.handshake, handshake_crypto.len);
            }
            conn.handshake_space.ack_needed = false;
        }

        // ---- 1-RTT packet ----
        if (want_one_rtt) {
            const built = try buildShortPacket(
                self.response_buffer[offset..],
                .{
                    .conn = conn,
                    .keys = &application_keys_opt.?,
                    .ack_largest = if (conn.application_space.ack_needed) conn.application_space.largest_received else null,
                    .send_handshake_done = !conn.handshake_done_sent,
                },
            );
            offset += built.bytes_written;
            conn.application_space.ack_needed = false;
            if (!conn.handshake_done_sent) conn.handshake_done_sent = true;
        }

        if (amp_cap_active) conn.amp_bytes_sent +%= offset;
        return self.response_buffer[0..offset];
    }

    /// Get count of active connections
    pub fn connectionCount(self: *const Handler) usize {
        return self.pool.count();
    }

    /// Clean up closed connections
    pub fn cleanup(self: *Handler) void {
        // Track how many connections we're closing
        var it = self.pool.iterator();
        while (it.next()) |conn| {
            if (!conn.isAlive() or conn.isIdleTimedOut()) {
                const is_error = conn.close_error != null and conn.close_error.? != .no_error;
                const is_timeout = conn.isIdleTimedOut();
                metrics_mw.getStore().recordQuicConnectionClose(is_error, is_timeout);
            }
        }
        self.pool.cleanup();
    }

    /// Record RTT sample from ACK processing
    pub fn recordRttSample(rtt_us: u64) void {
        metrics_mw.getStore().recordQuicRtt(rtt_us);
    }

    /// Record packet sent
    pub fn recordPacketSent() void {
        metrics_mw.getStore().recordQuicPackets(1, 0, 0);
    }

    /// Record packet lost
    pub fn recordPacketLost() void {
        metrics_mw.getStore().recordQuicPackets(0, 0, 1);
    }
};

/// Build a single QUIC long-header packet (Initial or Handshake) into `out`.
/// Lays down the header, an optional ACK frame, a CRYPTO frame carrying the
/// caller-supplied handshake bytes, optional PADDING to satisfy the RFC 9000
/// §14.1 1200-byte minimum on the *datagram*, then runs AEAD packet
/// protection + header protection over the result.
///
/// The ACK frame is generated via `PacketNumberSpace.collectAckRanges`
/// through the same `writeAckMultiRange` path as `buildShortPacket` —
/// Initial and Handshake packets rarely see gaps in practice, but
/// sharing the ACK code path keeps the builder behavior uniform across
/// all three packet number spaces so there's no "this builder generates
/// single-range, that builder generates multi-range" asymmetry to
/// reason about.
/// A pending CONNECTION_CLOSE to serialize into an outgoing packet. Used by
/// the send path when a connection has entered the closing state.
const ClosePayload = struct {
    /// Raw error code: a QUIC TransportError for a transport close, or an
    /// application (HTTP/3) error code for an application close.
    error_code: u64,
    /// true -> application close (frame 0x1d, RFC 9000 §19.19); false ->
    /// transport close (frame 0x1c).
    is_app: bool,
    reason: []const u8 = "",
};

/// Write the pending CONNECTION_CLOSE frame into `out`, returning bytes used.
fn writeCloseFrame(out: []u8, c: ClosePayload) Error!usize {
    return if (c.is_app)
        frame.writeApplicationClose(out, c.error_code, c.reason) catch Error.HandshakeFailed
    else
        frame.writeConnectionClose(out, c.error_code, null, c.reason) catch Error.HandshakeFailed;
}

const BuildPacketOptions = struct {
    packet_type: types.PacketType,
    conn: *connection.Connection,
    crypto_data: []const u8,
    keys: *const crypto.Keys,
    /// If set, emit this CONNECTION_CLOSE frame and no CRYPTO. The closing
    /// send path uses this to tear the connection down at the right level.
    close: ?ClosePayload = null,
    /// If non-zero, pad so the total datagram (this packet + everything
    /// already in the buffer up to `datagram_bytes_so_far`) reaches at least
    /// this many bytes.
    pad_datagram_to: usize,
    datagram_bytes_so_far: usize,
    /// If non-null, emit an ACK frame for the matching packet number
    /// space. The builder walks `space.collectAckRanges` internally to
    /// derive the first range and any additional ranges — callers only
    /// need to say "yes, I want an ACK" by setting this to the
    /// `largest_received` value.
    ack_largest: ?u64,
};

const BuildPacketResult = struct {
    bytes_written: usize,
    packet_number: u64 = 0,
};

fn buildHandshakePacket(out: []u8, opts: BuildPacketOptions) Error!BuildPacketResult {
    const conn_ref = opts.conn;

    // ---- Header ----
    var off: usize = 0;

    // First byte: long header (0x80) | fixed (0x40) | type (00=Initial, 10=Handshake)
    // | reserved 00 | PN length (2 low bits, filled after PN is computed)
    const type_bits: u8 = switch (opts.packet_type) {
        .initial => 0x00,
        .handshake => 0x20,
        else => return Error.InvalidPacket,
    };
    if (off >= out.len) return Error.HandshakeFailed;
    const first_byte_offset = off;
    out[off] = 0xc0 | type_bits;
    off += 1;

    // Version (QUIC v1)
    if (off + 4 > out.len) return Error.HandshakeFailed;
    out[off] = 0x00;
    out[off + 1] = 0x00;
    out[off + 2] = 0x00;
    out[off + 3] = 0x01;
    off += 4;

    // DCID length + DCID
    if (off + 1 + conn_ref.peer_cid.len > out.len) return Error.HandshakeFailed;
    out[off] = conn_ref.peer_cid.len;
    off += 1;
    if (conn_ref.peer_cid.len > 0) {
        @memcpy(out[off .. off + conn_ref.peer_cid.len], conn_ref.peer_cid.slice());
        off += conn_ref.peer_cid.len;
    }

    // SCID length + SCID
    if (off + 1 + conn_ref.our_cid.len > out.len) return Error.HandshakeFailed;
    out[off] = conn_ref.our_cid.len;
    off += 1;
    if (conn_ref.our_cid.len > 0) {
        @memcpy(out[off .. off + conn_ref.our_cid.len], conn_ref.our_cid.slice());
        off += conn_ref.our_cid.len;
    }

    // Token length (Initial only, always 0 for server-side response)
    if (opts.packet_type == .initial) {
        if (off >= out.len) return Error.HandshakeFailed;
        out[off] = 0x00;
        off += 1;
    }

    // Length field placeholder — encoded as a 2-byte varint (0x4000 | value).
    // We'll fill it in once we know the payload+tag size.
    if (off + 2 > out.len) return Error.HandshakeFailed;
    const length_offset = off;
    off += 2;

    // Packet number — dynamically sized per RFC 9000 §17.1
    const pn_offset = off;
    const space_kind: types.PacketNumberSpace = switch (opts.packet_type) {
        .initial => .initial,
        .handshake => .handshake,
        else => return Error.InvalidPacket,
    };
    const space = conn_ref.getPacketSpace(space_kind);
    const pn = space.allocatePacketNumber();
    const pn_encoded = crypto.encodePacketNumber(pn, space.largest_acked orelse 0);
    const pn_len = pn_encoded.len;
    if (off + pn_len > out.len) return Error.HandshakeFailed;
    @memcpy(out[off .. off + pn_len], pn_encoded.bytes[0..pn_len]);
    off += pn_len;
    out[first_byte_offset] |= @as(u8, pn_len - 1);

    const header_len = off;

    // ---- Plaintext payload ----
    // Optional ACK frame. Walks the matching packet number space's
    // receive bitmap via `collectAckRanges` so we never claim packets
    // we haven't actually seen, and shares the multi-range ACK path
    // with `buildShortPacket` — there's no asymmetry between long-
    // header and short-header ACK generation. On lossless paths the
    // additional-range slice is empty and the encoding is identical
    // to the pre-multi-range single-range form.
    if (opts.ack_largest) |largest| {
        var range_buf: [MAX_ACK_RANGES]frame.AckRange = undefined;
        const ranges = space.collectAckRanges(&range_buf);
        const additional = range_buf[0..ranges.additional_count];
        const acked = frame.writeAckMultiRange(
            out[off..],
            largest,
            ranges.first_range,
            additional,
            0, // ack_delay is reported as 0, which is acceptable here
        ) catch return Error.HandshakeFailed;
        off += acked;
    }

    // CONNECTION_CLOSE (RFC 9000 §10.2): on the closing path we emit just the
    // close frame (the caller passes empty crypto_data), tearing the
    // connection down at this encryption level.
    if (opts.close) |c| {
        off += try writeCloseFrame(out[off..], c);
    }

    // CRYPTO frame carrying the TLS handshake bytes (if any).
    // Uses the per-space crypto_send_offset for correct multi-packet flights.
    if (opts.crypto_data.len > 0) {
        const written = frame.writeCrypto(out[off..], space.crypto_send_offset, opts.crypto_data) catch return Error.HandshakeFailed;
        off += written;
        space.crypto_send_offset += opts.crypto_data.len;
    }

    // PADDING to satisfy the datagram minimum (RFC 9000 §14.1)
    if (opts.pad_datagram_to > 0) {
        // Required total datagram size minus what's already in the buffer
        // before this packet. The current packet contributes `off` plain
        // bytes plus AEAD_TAG_LEN once protected.
        const target = opts.pad_datagram_to;
        const bytes_before = opts.datagram_bytes_so_far;
        const min_packet_size = if (target > bytes_before) target - bytes_before else 0;
        // Account for the AEAD tag that protectPacket will append.
        while (off + crypto.AEAD_TAG_LEN < min_packet_size) {
            if (off >= out.len) return Error.HandshakeFailed;
            out[off] = 0x00; // PADDING frame (frame type 0x00)
            off += 1;
        }
    }

    // ---- Length field fixup ----
    const payload_len = off - header_len;
    const length_value: u64 = pn_len + payload_len + crypto.AEAD_TAG_LEN;
    // 2-byte varint: 0x40 | high6 || low8
    if (length_value > 0x3fff) return Error.HandshakeFailed;
    out[length_offset] = @intCast(0x40 | ((length_value >> 8) & 0x3f));
    out[length_offset + 1] = @intCast(length_value & 0xff);

    // ---- AEAD packet protection + header protection ----
    const protected_len = crypto.protectPacket(
        opts.keys,
        pn,
        header_len,
        pn_offset,
        pn_len,
        out,
        off,
    ) catch return Error.HandshakeFailed;

    // Record the sent packet in the zero-alloc ring buffer for loss
    // detection and RTT estimation (RFC 9002).
    const has_crypto = opts.crypto_data.len > 0;
    const has_ack = opts.ack_largest != null;
    conn_ref.recordPacketSent(pn, space_kind, protected_len, has_crypto or !has_ack);

    return .{ .bytes_written = protected_len, .packet_number = pn };
}

/// Options for building a short-header (1-RTT) packet.
///
/// Exposed so the Server's response path can call `buildShortPacket`
/// directly instead of maintaining its own parallel 1-RTT builder.
/// Unifying on a single builder is the prerequisite for GSO batching:
/// every 1-RTT packet needs the same layout so a run of them can be
/// handed to `UDP_SEGMENT` in one sendmsg.
pub const BuildShortPacketOptions = struct {
    conn: *connection.Connection,
    keys: *const crypto.Keys,
    /// If non-null, emit an ACK frame for the application packet
    /// number space covering every received packet in the current
    /// 64-bit bitmap window. The builder walks
    /// `conn.application_space.collectAckRanges` internally — callers
    /// only need to say "yes, I want an ACK" by setting this to the
    /// `largest_received` value.
    ack_largest: ?u64 = null,
    /// Should this packet include a HANDSHAKE_DONE frame?
    send_handshake_done: bool = false,
    /// Optional STREAM frame payload to include. When set the builder
    /// writes a STREAM frame with the given stream_id / data / fin
    /// after any ACK / HANDSHAKE_DONE / pending-uni-stream frames,
    /// before padding-for-HP-sample and encryption. Used by the h3
    /// response path to emit each 1200-byte response chunk through
    /// the unified builder.
    stream_data: ?StreamFramePayload = null,
    /// If non-zero, pad the packet with PADDING frames so the final
    /// protected packet (after the AEAD tag) is exactly this many bytes.
    /// Used by the GSO send path: every segment in a UDP_SEGMENT batch
    /// must be exactly the segment size except the last, so all but the
    /// final response chunk are padded to GSO_SEGMENT_SIZE. Safe because
    /// the STREAM frame always carries an explicit length, so trailing
    /// 0x00 PADDING frames are not mistaken for stream data.
    pad_to: usize = 0,
    /// If set, emit this CONNECTION_CLOSE frame and nothing else (no
    /// HANDSHAKE_DONE, uni-stream, flow-control, or STREAM frames). Used by
    /// the closing send path to tear the connection down in 1-RTT.
    close: ?ClosePayload = null,
};

pub const StreamFramePayload = struct {
    stream_id: u64,
    offset: u64 = 0,
    data: []const u8,
    fin: bool,
};

/// Build a single 1-RTT (short header) QUIC packet into `out`. Layout is
/// much simpler than long-header: just flags byte + DCID + packet number,
/// then frames, then AEAD + header protection.
pub fn buildShortPacket(out: []u8, opts: BuildShortPacketOptions) Error!BuildPacketResult {
    const conn_ref = opts.conn;
    var off: usize = 0;

    // Short header first byte (RFC 9000 §17.3.1):
    //   0|1|S|R|R|K|P|P
    //   ^   ^   ^   ^----- packet number length (00 = 1 byte)
    //   |   |   key phase (0)
    //   |   spin bit (0)
    //   fixed bit (1)
    // High bit (form) = 0 = short header.
    if (off >= out.len) return Error.HandshakeFailed;
    // Short header first byte: form=0, fixed=1, spin=0, reserved=00,
    // key_phase from connection state, PN length (2 low bits, filled below).
    const kp_bit: u8 = if (conn_ref.current_key_phase) 0x04 else 0x00;
    const first_byte_offset = off;
    out[off] = 0x40 | kp_bit;
    off += 1;

    // DCID: peer's connection ID (no length byte in short header form;
    // both endpoints know each other's CID lengths from the handshake).
    if (off + conn_ref.peer_cid.len > out.len) return Error.HandshakeFailed;
    if (conn_ref.peer_cid.len > 0) {
        @memcpy(out[off .. off + conn_ref.peer_cid.len], conn_ref.peer_cid.slice());
        off += conn_ref.peer_cid.len;
    }

    // Packet number — dynamically sized per RFC 9000 §17.1
    const pn_offset = off;
    const pn = conn_ref.application_space.allocatePacketNumber();
    const pn_encoded = crypto.encodePacketNumber(pn, conn_ref.application_space.largest_acked orelse 0);
    const pn_len = pn_encoded.len;
    if (off + pn_len > out.len) return Error.HandshakeFailed;
    @memcpy(out[off .. off + pn_len], pn_encoded.bytes[0..pn_len]);
    off += pn_len;
    out[first_byte_offset] |= @as(u8, pn_len - 1);

    const header_len = off;

    // ---- Plaintext payload ----

    // Capture ack-eliciting signals BEFORE writing frames, because the
    // write path clears pending state (needsMaxData, hasPendingPathResponse,
    // etc.) as a side effect.
    const had_pending_uni = conn_ref.has1RttPayloadPending();
    const had_max_data = conn_ref.needsMaxData();
    const had_path_response = conn_ref.hasPendingPathResponse();

    // ACK frame (per-application-space). Walk the receive bitmap to
    // collect multi-range acknowledgements so lossy paths don't force
    // the peer to retransmit everything below the first gap.
    // `opts.ack_first_range` is ignored here — we compute it fresh
    // from the connection's packet number space, which is the same
    // data the caller looked at (no risk of skew).
    if (opts.ack_largest) |largest| {
        var range_buf: [MAX_ACK_RANGES]frame.AckRange = undefined;
        const ranges = conn_ref.application_space.collectAckRanges(&range_buf);
        const additional = range_buf[0..ranges.additional_count];
        const acked = frame.writeAckMultiRange(
            out[off..],
            largest,
            ranges.first_range,
            additional,
            0, // ack_delay is reported as 0, which is acceptable here
        ) catch return Error.HandshakeFailed;
        off += acked;
    }

    // CONNECTION_CLOSE short-header path: emit just the close frame (after any
    // ACK) and skip every other optional frame — we are tearing the
    // connection down, not advancing it.
    if (opts.close) |c| {
        off += try writeCloseFrame(out[off..], c);
    } else {

    // HANDSHAKE_DONE frame (sent exactly once after handshake completes)
    if (opts.send_handshake_done) {
        const written = frame.writeHandshakeDone(out[off..]) catch return Error.HandshakeFailed;
        off += written;
    }

    // Drain pending bytes from the server's three required uni streams
    // (control / QPACK encoder / QPACK decoder). The control stream
    // carries the SETTINGS frame; the QPACK streams carry just their
    // type byte (until we add dynamic-table support). The h3 client
    // (curl/ngtcp2) waits for all three streams to be opened before
    // accepting response data on request streams.
    while (conn_ref.nextPendingUniStream()) |uni| {
        const written = frame.writeStream(out[off..], uni.stream_id, 0, uni.data, false) catch return Error.HandshakeFailed;
        off += written;
        conn_ref.clearPendingUniStream(uni.stream_id);
    }

    // ---- Transport control frames (RFC 9000 §19) ----
    //
    // These are computed lazily by Connection when flow-control
    // thresholds are crossed or PATH_CHALLENGE is received, but they
    // were never emitted on the wire until now.

    // MAX_DATA: grow the connection-level receive window.
    if (conn_ref.needsMaxData()) {
        const written = conn_ref.buildMaxDataFrame(out[off..]) catch 0;
        off += written;
    }

    // MAX_STREAM_DATA: grow per-stream receive windows.
    // Emit up to 4 per packet to limit frame bloat.
    {
        var max_sd_count: usize = 0;
        while (max_sd_count < 4) : (max_sd_count += 1) {
            const sid = conn_ref.getStreamNeedingFlowControl() orelse break;
            const written = conn_ref.buildMaxStreamDataFrame(out[off..], sid) catch break;
            off += written;
        }
    }

    // PATH_RESPONSE: reply to a received PATH_CHALLENGE.
    if (conn_ref.takePendingPathResponse()) |path_data| {
        const written = frame.writePathResponse(out[off..], path_data) catch 0;
        off += written;
    }

    // MAX_STREAMS: grow the peer's bidi stream limit when > 50%
    // of the current grant is consumed (RFC 9000 §19.11).
    if (conn_ref.needsMaxStreamsBidi()) {
        const written = conn_ref.buildMaxStreamsBidiFrame(out[off..]) catch 0;
        off += written;
    }

    // Optional response STREAM frame for the h3 data path. The Server
    // passes one of these per response chunk via `opts.stream_data`;
    // pre-PR-PERF-0 each chunk went through a separate
    // `server.zig::buildStreamPacket` builder that bypassed the ACK /
    // HANDSHAKE_DONE / uni-stream path entirely. Now every 1-RTT
    // packet is built through this single function.
    if (opts.stream_data) |sd| {
        if (off + sd.data.len + 16 > out.len) return Error.HandshakeFailed;
        const written = frame.writeStream(out[off..], sd.stream_id, sd.offset, sd.data, sd.fin) catch return Error.HandshakeFailed;
        off += written;
    }

    } // end: not a CONNECTION_CLOSE packet

    // Need at least one byte of plaintext (a PING frame, type 0x01) so
    // header protection has a sample to work on. RFC 9001 §5.4.2: the
    // packet must have at least 4 bytes of payload after the packet
    // number for the HP sample.
    while (off - header_len < 4) {
        if (off >= out.len) return Error.HandshakeFailed;
        out[off] = 0x00; // PADDING
        off += 1;
    }

    // GSO segment padding: pad with PADDING frames so the protected
    // packet (plaintext + AEAD tag) is exactly `opts.pad_to` bytes. The
    // GSO batch path requires every non-final segment to be the same
    // size. protectPacket appends crypto.AEAD_TAG_LEN, so pad the
    // plaintext until off + AEAD_TAG_LEN reaches pad_to.
    if (opts.pad_to > 0) {
        while (off + crypto.AEAD_TAG_LEN < opts.pad_to) {
            if (off >= out.len) return Error.HandshakeFailed;
            out[off] = 0x00; // PADDING frame (type 0x00)
            off += 1;
        }
    }

    // ---- AEAD + header protection ----
    const protected_len = crypto.protectPacket(
        opts.keys,
        pn,
        header_len,
        pn_offset,
        pn_len,
        out,
        off,
    ) catch return Error.HandshakeFailed;

    // Record the sent packet for loss detection (RFC 9002). A packet
    // is ACK-eliciting if it contains anything other than just an ACK.
    // Uses pre-capture flags since frame writing clears pending state.
    const ack_eliciting = opts.send_handshake_done or
        (opts.stream_data != null) or
        had_pending_uni or
        had_max_data or
        had_path_response;
    conn_ref.recordPacketSent(pn, .application, protected_len, ack_eliciting);

    return .{ .bytes_written = protected_len, .packet_number = pn };
}

// Tests
test "handler initialization" {
    if (!build_options.enable_http3) return;
    const allocator = std.testing.allocator;
    var handler = Handler.init(allocator, true, 100);
    defer handler.deinit();

    try std.testing.expectEqual(@as(usize, 0), handler.connectionCount());
}

test "handler processes Initial packet" {
    if (!build_options.enable_http3) return;
    const allocator = std.testing.allocator;
    var server_handler = Handler.init(allocator, true, 100);
    defer server_handler.deinit();

    const dcid_bytes = [_]u8{0xaa} ** 8;
    const scid_bytes = [_]u8{0xbb} ** 4;
    var pkt_buf: [types.Constants.min_initial_packet_size]u8 = undefined;
    const packet_bytes = try test_utils.buildClientInitialPacket(&pkt_buf, &dcid_bytes, &scid_bytes, 256);

    var peer_addr: connection_pool.SockAddrStorage = undefined;
    @memset(std.mem.asBytes(&peer_addr), 0);

    const result = try server_handler.processPacket(packet_bytes, peer_addr);
    try std.testing.expect(result.new_connection);
    try std.testing.expect(result.conn != null);
    try std.testing.expect(result.response != null);
    try std.testing.expectEqual(@as(usize, 1), server_handler.connectionCount());
}

test "handler drops sub-1200-byte Initial (anti-amplification)" {
    if (!build_options.enable_http3) return;
    const allocator = std.testing.allocator;
    var server_handler = Handler.init(allocator, true, 100);
    defer server_handler.deinit();

    const dcid_bytes = [_]u8{0xaa} ** 8;
    const scid_bytes = [_]u8{0xbb} ** 4;
    var pkt_buf: [types.Constants.min_initial_packet_size]u8 = undefined;
    const packet_bytes = try test_utils.buildClientInitialPacket(&pkt_buf, &dcid_bytes, &scid_bytes, 256);

    var peer_addr: connection_pool.SockAddrStorage = undefined;
    @memset(std.mem.asBytes(&peer_addr), 0);

    // Truncate below 1200 bytes: header still parses, but the datagram is too
    // small per RFC 9000 §14.1, so no connection must be created.
    const short = packet_bytes[0..1150];
    try std.testing.expectError(Error.InvalidPacket, server_handler.processPacket(short, peer_addr));
    try std.testing.expectEqual(@as(usize, 0), server_handler.connectionCount());
}

// ---- Builder wire-format round trips ----
// The two packet builders previously had only the single end-to-end
// "processes Initial packet" test above, which never inspects what goes
// on the wire. These drive each builder directly and then parse + unprotect
// the bytes back, locking in the header layout, the Length-field fixup, and
// frame placement. They use AES-128-GCM from std (no TLS provider), so they
// run in the base build alongside the parser tests — encrypting and
// decrypting with the same key set means the exact key bytes don't matter.

test "buildHandshakePacket produces a parseable, decryptable Handshake packet" {
    const allocator = std.testing.allocator;
    const peer_cid = types.ConnectionId.init(&[_]u8{ 0xc1, 0xc2, 0xc3, 0xc4 });
    var conn = connection.Connection.init(allocator, true, peer_cid);
    defer conn.deinit();

    const keys = crypto.deriveKeysFromSecret(&([_]u8{0x37} ** 32));
    const crypto_payload = [_]u8{ 0xaa, 0xbb, 0xcc, 0xdd, 0xee };

    var out: [512]u8 = undefined;
    const built = try buildHandshakePacket(&out, .{
        .packet_type = .handshake,
        .conn = &conn,
        .crypto_data = &crypto_payload,
        .keys = &keys,
        .pad_datagram_to = 0,
        .datagram_bytes_so_far = 0,
        .ack_largest = null,
    });
    try std.testing.expect(built.bytes_written > 0);

    // Parse the long header back out of the protected bytes.
    const parsed = packet.parseHeader(out[0..built.bytes_written], 0);
    try std.testing.expectEqual(packet.ParseState.complete, parsed.state);
    const lh = parsed.header.?.long;
    try std.testing.expectEqual(types.PacketType.handshake, lh.packet_type);
    try std.testing.expectEqual(@as(u32, 1), lh.version);
    try std.testing.expectEqualSlices(u8, peer_cid.slice(), lh.dcid.slice());

    // Decrypt and confirm the CRYPTO frame carries our bytes verbatim.
    var dec: [512]u8 = undefined;
    @memcpy(dec[0..built.bytes_written], out[0..built.bytes_written]);
    const un = try crypto.unprotectPacket(&keys, 0, lh.packet_number_offset, dec[0..], built.bytes_written);
    const payload = dec[un.header_len .. un.header_len + un.payload_len];
    var saw_crypto = false;
    var off: usize = 0;
    while (off < payload.len) {
        const fr = try frame.parseFrame(payload[off..]);
        off += fr.consumed;
        if (fr.frame == .crypto) {
            try std.testing.expectEqualSlices(u8, &crypto_payload, fr.frame.crypto.data);
            saw_crypto = true;
        }
    }
    try std.testing.expect(saw_crypto);
}

test "buildShortPacket produces a parseable, decryptable 1-RTT packet" {
    const allocator = std.testing.allocator;
    // Fixed 8-byte peer CID so the DCID length is known when parsing back
    // (short headers carry no DCID-length byte).
    const peer_cid = types.ConnectionId.init(&[_]u8{ 0xd1, 0xd2, 0xd3, 0xd4, 0xd5, 0xd6, 0xd7, 0xd8 });
    var conn = connection.Connection.init(allocator, true, peer_cid);
    defer conn.deinit();

    const keys = crypto.deriveKeysFromSecret(&([_]u8{0x42} ** 32));

    var out: [256]u8 = undefined;
    const built = try buildShortPacket(&out, .{
        .conn = &conn,
        .keys = &keys,
        .ack_largest = null,
        .send_handshake_done = true,
    });
    try std.testing.expect(built.bytes_written > 0);

    // Parse the short header back; the DCID is the peer CID we sent to.
    const parsed = packet.parseHeader(out[0..built.bytes_written], peer_cid.len);
    try std.testing.expectEqual(packet.ParseState.complete, parsed.state);
    const sh = parsed.header.?.short;
    try std.testing.expectEqualSlices(u8, peer_cid.slice(), sh.dcid.slice());

    // Decrypt and confirm the HANDSHAKE_DONE frame we asked for is present.
    var dec: [256]u8 = undefined;
    @memcpy(dec[0..built.bytes_written], out[0..built.bytes_written]);
    const un = try crypto.unprotectPacket(&keys, 0, sh.packet_number_offset, dec[0..], built.bytes_written);
    const payload = dec[un.header_len .. un.header_len + un.payload_len];
    var saw_handshake_done = false;
    var off: usize = 0;
    while (off < payload.len) {
        const fr = try frame.parseFrame(payload[off..]);
        off += fr.consumed;
        if (fr.frame == .handshake_done) saw_handshake_done = true;
    }
    try std.testing.expect(saw_handshake_done);
}

test "buildResponseFlight emits a 1-RTT CONNECTION_CLOSE when the connection is closing" {
    if (!build_options.enable_http3) return;
    const allocator = std.testing.allocator;
    var handler = Handler.init(allocator, true, 100);
    defer handler.deinit();

    const peer_cid = types.ConnectionId.init(&[_]u8{ 0xd1, 0xd2, 0xd3, 0xd4, 0xd5, 0xd6, 0xd7, 0xd8 });
    var conn = connection.Connection.init(allocator, true, peer_cid);
    defer conn.deinit();

    const keys = crypto.deriveKeysFromSecret(&([_]u8{0x42} ** 32));
    conn.crypto_ctx.application.server = keys;
    conn.handshake_done_sent = true; // 1-RTT established -> short-header close
    conn.address_validated = true; // lift the anti-amplification gate
    conn.close(.frame_encoding_error, "bad frame");

    const flight = try handler.buildResponseFlight(&conn);
    try std.testing.expect(flight.len > 0);
    try std.testing.expect(conn.close_sent);

    // Decrypt the short-header packet and confirm it carries a transport
    // CONNECTION_CLOSE with the frame_encoding_error code.
    var dec: [512]u8 = undefined;
    @memcpy(dec[0..flight.len], flight);
    const parsed = packet.parseHeader(dec[0..flight.len], peer_cid.len);
    try std.testing.expectEqual(packet.ParseState.complete, parsed.state);
    const sh = parsed.header.?.short;
    const un = try crypto.unprotectPacket(&keys, 0, sh.packet_number_offset, dec[0..], flight.len);
    const payload = dec[un.header_len .. un.header_len + un.payload_len];
    var saw_close = false;
    var off: usize = 0;
    while (off < payload.len) {
        const fr = try frame.parseFrame(payload[off..]);
        off += fr.consumed;
        if (fr.frame == .connection_close) {
            saw_close = true;
            try std.testing.expectEqual(
                @as(u64, @intFromEnum(types.TransportError.frame_encoding_error)),
                fr.frame.connection_close.error_code,
            );
        }
    }
    try std.testing.expect(saw_close);
}

fn closingConnForTest(allocator: std.mem.Allocator) connection.Connection {
    const peer_cid = types.ConnectionId.init(&[_]u8{ 0xd1, 0xd2, 0xd3, 0xd4, 0xd5, 0xd6, 0xd7, 0xd8 });
    return connection.Connection.init(allocator, true, peer_cid);
}

test "processFrames: empty payload closes with PROTOCOL_VIOLATION" {
    if (!build_options.enable_http3) return;
    var conn = closingConnForTest(std.testing.allocator);
    defer conn.deinit();
    try Handler.processFrames(&conn, &[_]u8{});
    try std.testing.expectEqual(connection.State.closing, conn.state);
    try std.testing.expectEqual(types.TransportError.protocol_violation, conn.close_error.?);
}

test "processFrames: unknown frame type closes with FRAME_ENCODING_ERROR" {
    if (!build_options.enable_http3) return;
    var conn = closingConnForTest(std.testing.allocator);
    defer conn.deinit();
    // 0x2a is an unassigned frame type.
    try Handler.processFrames(&conn, &[_]u8{0x2a});
    try std.testing.expectEqual(types.TransportError.frame_encoding_error, conn.close_error.?);
}

test "processFrames: HANDSHAKE_DONE from a client closes with PROTOCOL_VIOLATION" {
    if (!build_options.enable_http3) return;
    var conn = closingConnForTest(std.testing.allocator);
    defer conn.deinit();
    try Handler.processFrames(&conn, &[_]u8{0x1e}); // HANDSHAKE_DONE
    try std.testing.expectEqual(types.TransportError.protocol_violation, conn.close_error.?);
}

test "processFrames: NEW_TOKEN from a client closes with PROTOCOL_VIOLATION" {
    if (!build_options.enable_http3) return;
    var conn = closingConnForTest(std.testing.allocator);
    defer conn.deinit();
    // NEW_TOKEN (0x07): token length 1, one token byte.
    try Handler.processFrames(&conn, &[_]u8{ 0x07, 0x01, 0xaa });
    try std.testing.expectEqual(types.TransportError.protocol_violation, conn.close_error.?);
}

test "processFrames: MAX_STREAMS above 2^60 closes with FRAME_ENCODING_ERROR" {
    if (!build_options.enable_http3) return;
    var conn = closingConnForTest(std.testing.allocator);
    defer conn.deinit();
    // MAX_STREAMS bidi (0x12) with Maximum Streams = 2^60 + 1 (8-byte varint).
    try Handler.processFrames(&conn, &[_]u8{ 0x12, 0xd0, 0, 0, 0, 0, 0, 0, 1 });
    try std.testing.expectEqual(types.TransportError.frame_encoding_error, conn.close_error.?);
}

test "processFrames: STREAMS_BLOCKED above 2^60 closes with FRAME_ENCODING_ERROR" {
    if (!build_options.enable_http3) return;
    var conn = closingConnForTest(std.testing.allocator);
    defer conn.deinit();
    // STREAMS_BLOCKED bidi (0x16) with Maximum Streams = 2^60 + 1.
    try Handler.processFrames(&conn, &[_]u8{ 0x16, 0xd0, 0, 0, 0, 0, 0, 0, 1 });
    try std.testing.expectEqual(types.TransportError.frame_encoding_error, conn.close_error.?);
}

test "processFrames: NEW_CONNECTION_ID with a zero-length CID closes with FRAME_ENCODING_ERROR" {
    if (!build_options.enable_http3) return;
    var conn = closingConnForTest(std.testing.allocator);
    defer conn.deinit();
    // NEW_CONNECTION_ID (0x18): seq=1, retire_prior_to=0, CID length 0,
    // then a 16-byte stateless reset token (zeros).
    var payload: [20]u8 = [_]u8{0} ** 20;
    payload[0] = 0x18;
    payload[1] = 0x01; // sequence_number
    payload[2] = 0x00; // retire_prior_to
    payload[3] = 0x00; // CID length = 0
    try Handler.processFrames(&conn, &payload);
    try std.testing.expectEqual(types.TransportError.frame_encoding_error, conn.close_error.?);
}

test "processFrames: RETIRE_CONNECTION_ID for an unissued sequence closes with PROTOCOL_VIOLATION" {
    if (!build_options.enable_http3) return;
    var conn = closingConnForTest(std.testing.allocator);
    defer conn.deinit();
    // RETIRE_CONNECTION_ID (0x19) with sequence number 5; we issued only seq 0.
    try Handler.processFrames(&conn, &[_]u8{ 0x19, 0x05 });
    try std.testing.expectEqual(types.TransportError.protocol_violation, conn.close_error.?);
}

test "processCryptoFrames: a frame not allowed in a handshake packet closes with PROTOCOL_VIOLATION" {
    if (!build_options.enable_http3) return;
    var conn = closingConnForTest(std.testing.allocator);
    defer conn.deinit();
    // PATH_CHALLENGE (0x1a) with its 8 data bytes is not permitted in Initial
    // or Handshake packets.
    try Handler.processCryptoFrames(&conn, &[_]u8{ 0x1a, 1, 2, 3, 4, 5, 6, 7, 8 }, types.PacketNumberSpace.handshake);
    try std.testing.expectEqual(types.TransportError.protocol_violation, conn.close_error.?);
}

test "processCryptoFrames: CRYPTO past the reassembly limit closes with CRYPTO_BUFFER_EXCEEDED" {
    if (!build_options.enable_http3) return;
    var conn = closingConnForTest(std.testing.allocator);
    defer conn.deinit();
    // CRYPTO (0x06) at offset 20000 (> the 16 KiB reassembly window), length 1.
    try Handler.processCryptoFrames(&conn, &[_]u8{ 0x06, 0x80, 0x00, 0x4e, 0x20, 0x01, 0xaa }, types.PacketNumberSpace.initial);
    try std.testing.expectEqual(types.TransportError.crypto_buffer_exceeded, conn.close_error.?);
}

test "processFrames: STREAM frame on a server-initiated stream closes with STREAM_STATE_ERROR" {
    if (!build_options.enable_http3) return;
    var conn = closingConnForTest(std.testing.allocator);
    defer conn.deinit();
    // STREAM (0x08) on stream id 3 (server-initiated unidirectional).
    try Handler.processFrames(&conn, &[_]u8{ 0x08, 0x03, 0xaa });
    try std.testing.expectEqual(types.TransportError.stream_state_error, conn.close_error.?);
}

test "processFrames: RESET_STREAM for a send-only stream closes with STREAM_STATE_ERROR" {
    if (!build_options.enable_http3) return;
    var conn = closingConnForTest(std.testing.allocator);
    defer conn.deinit();
    // RESET_STREAM (0x04) for stream id 3 (send-only, server uni): id, err, final size.
    try Handler.processFrames(&conn, &[_]u8{ 0x04, 0x03, 0x00, 0x00 });
    try std.testing.expectEqual(types.TransportError.stream_state_error, conn.close_error.?);
}

test "processFrames: STOP_SENDING for an uncreated stream closes with STREAM_STATE_ERROR" {
    if (!build_options.enable_http3) return;
    var conn = closingConnForTest(std.testing.allocator);
    defer conn.deinit();
    // STOP_SENDING (0x05) for stream id 1 (server-initiated, never created): id, err.
    try Handler.processFrames(&conn, &[_]u8{ 0x05, 0x01, 0x00 });
    try std.testing.expectEqual(types.TransportError.stream_state_error, conn.close_error.?);
}

test "processFrames: MAX_STREAM_DATA for a receive-only stream closes with STREAM_STATE_ERROR" {
    if (!build_options.enable_http3) return;
    var conn = closingConnForTest(std.testing.allocator);
    defer conn.deinit();
    // MAX_STREAM_DATA (0x11) for stream id 2 (client uni, receive-only): id, limit.
    try Handler.processFrames(&conn, &[_]u8{ 0x11, 0x02, 0x10 });
    try std.testing.expectEqual(types.TransportError.stream_state_error, conn.close_error.?);
}

test "processFrames: MAX_STREAM_DATA for an uncreated server stream closes with STREAM_STATE_ERROR" {
    if (!build_options.enable_http3) return;
    var conn = closingConnForTest(std.testing.allocator);
    defer conn.deinit();
    // MAX_STREAM_DATA (0x11) for stream id 1 (server-initiated, never created).
    try Handler.processFrames(&conn, &[_]u8{ 0x11, 0x01, 0x10 });
    try std.testing.expectEqual(types.TransportError.stream_state_error, conn.close_error.?);
}

test "buildShortPacket pad_to produces an exact-size, decryptable STREAM packet (GSO segment)" {
    const allocator = std.testing.allocator;
    const peer_cid = types.ConnectionId.init(&[_]u8{ 0xd1, 0xd2, 0xd3, 0xd4, 0xd5, 0xd6, 0xd7, 0xd8 });
    var conn = connection.Connection.init(allocator, true, peer_cid);
    defer conn.deinit();

    const keys = crypto.deriveKeysFromSecret(&([_]u8{0x42} ** 32));

    const SEG: usize = 1280;
    const body = [_]u8{0xAB} ** 1200;

    var out: [SEG]u8 = undefined;
    const built = try buildShortPacket(&out, .{
        .conn = &conn,
        .keys = &keys,
        .ack_largest = null,
        .stream_data = .{ .stream_id = 0, .offset = 0, .data = &body, .fin = false },
        .pad_to = SEG,
    });

    // The whole point of GSO padding: the protected packet is EXACTLY the
    // segment size, so it can sit in a fixed UDP_SEGMENT slot.
    try std.testing.expectEqual(SEG, built.bytes_written);

    // It must still decrypt and yield the full STREAM payload, with the
    // trailing PADDING frames parsing cleanly (not mistaken for data).
    const parsed = packet.parseHeader(out[0..built.bytes_written], peer_cid.len);
    try std.testing.expectEqual(packet.ParseState.complete, parsed.state);
    const sh = parsed.header.?.short;

    var dec: [SEG]u8 = undefined;
    @memcpy(dec[0..built.bytes_written], out[0..built.bytes_written]);
    const un = try crypto.unprotectPacket(&keys, 0, sh.packet_number_offset, dec[0..], built.bytes_written);
    const payload = dec[un.header_len .. un.header_len + un.payload_len];

    var saw_stream = false;
    var stream_len: usize = 0;
    var off: usize = 0;
    while (off < payload.len) {
        const fr = try frame.parseFrame(payload[off..]);
        off += fr.consumed;
        if (fr.frame == .stream) {
            saw_stream = true;
            stream_len = fr.frame.stream.data.len;
            try std.testing.expectEqualSlices(u8, &body, fr.frame.stream.data);
        }
    }
    try std.testing.expect(saw_stream);
    try std.testing.expectEqual(@as(usize, 1200), stream_len);
}

test "buildShortPacket without pad_to is natural-sized (final GSO segment)" {
    const allocator = std.testing.allocator;
    const peer_cid = types.ConnectionId.init(&[_]u8{ 0xd1, 0xd2, 0xd3, 0xd4, 0xd5, 0xd6, 0xd7, 0xd8 });
    var conn = connection.Connection.init(allocator, true, peer_cid);
    defer conn.deinit();
    const keys = crypto.deriveKeysFromSecret(&([_]u8{0x42} ** 32));

    const body = [_]u8{0xCD} ** 100;
    var out: [1280]u8 = undefined;
    const built = try buildShortPacket(&out, .{
        .conn = &conn,
        .keys = &keys,
        .stream_data = .{ .stream_id = 0, .offset = 0, .data = &body, .fin = true },
        // pad_to defaults to 0 → no padding → short final segment.
    });
    // A 100-byte body must NOT be padded to 1280.
    try std.testing.expect(built.bytes_written < 200);
}
