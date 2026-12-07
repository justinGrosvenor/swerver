const std = @import("std");
pub const frame = @import("http3/frame.zig");
pub const qpack = @import("http3/qpack.zig");
const clock = @import("../runtime/clock.zig");

/// HTTP/3 Protocol Stack
///
/// Processes HTTP/3 frames from QUIC streams and produces HTTP events.
/// Each QUIC connection should have one HTTP/3 Stack instance.

pub const Error = error{
    InvalidFrame,
    InvalidState,
    StreamError,
    QpackError,
    BufferTooSmall,
    ConnectionError,
    UnexpectedEnd,
};

/// HTTP/3 error codes (RFC 9114 §8.1) and QPACK error codes (RFC 9204 §8.3).
/// These are the error code carried by an application CONNECTION_CLOSE frame
/// (type 0x1d). When the Stack detects a connection-level violation it records
/// one of these in `conn_error_code`; the QUIC layer reads it and calls
/// Connection.closeApp so buildResponseFlight serializes the close.
pub const H3_NO_ERROR: u64 = 0x0100;
pub const H3_GENERAL_PROTOCOL_ERROR: u64 = 0x0101;
pub const H3_INTERNAL_ERROR: u64 = 0x0102;
pub const H3_STREAM_CREATION_ERROR: u64 = 0x0103;
pub const H3_CLOSED_CRITICAL_STREAM: u64 = 0x0104;
pub const H3_FRAME_UNEXPECTED: u64 = 0x0105;
pub const H3_FRAME_ERROR: u64 = 0x0106;
pub const H3_EXCESSIVE_LOAD: u64 = 0x0107;
pub const H3_ID_ERROR: u64 = 0x0108;
pub const H3_SETTINGS_ERROR: u64 = 0x0109;
pub const H3_MISSING_SETTINGS: u64 = 0x010a;
pub const H3_REQUEST_REJECTED: u64 = 0x010b;
pub const H3_REQUEST_CANCELLED: u64 = 0x010c;
pub const H3_REQUEST_INCOMPLETE: u64 = 0x010d;
pub const H3_MESSAGE_ERROR: u64 = 0x010e;
pub const H3_CONNECT_ERROR: u64 = 0x010f;
pub const H3_VERSION_FALLBACK: u64 = 0x0110;
pub const QPACK_DECOMPRESSION_FAILED: u64 = 0x0200;
pub const QPACK_ENCODER_STREAM_ERROR: u64 = 0x0201;
pub const QPACK_DECODER_STREAM_ERROR: u64 = 0x0202;

fn lowercaseName(store: *[64][64]u8, idx: *usize, name: []const u8) ![]const u8 {
    if (name.len == 0) return name;
    if (name[0] == ':') return name;
    var all_lower = true;
    for (name) |c| {
        if (c >= 'A' and c <= 'Z') {
            all_lower = false;
            break;
        }
    }
    if (all_lower) return name;
    if (idx.* >= store.len) return error.BufferTooSmall;
    if (name.len > store[idx.*].len) return error.BufferTooSmall;
    for (name, 0..) |c, i| {
        store[idx.*][i] = if (c >= 'A' and c <= 'Z') c + 32 else c;
    }
    const slot = store[idx.*][0..name.len];
    idx.* += 1;
    return slot;
}

/// HTTP/3 stream types (determined by stream ID)
pub const StreamType = enum {
    /// Bidirectional request stream (client-initiated)
    request,
    /// Control stream
    control,
    /// QPACK encoder stream
    qpack_encoder,
    /// QPACK decoder stream
    qpack_decoder,
    /// Push stream (server-initiated)
    push,
    /// Unknown unidirectional stream
    unknown,
};

/// HTTP/3 unidirectional stream type bytes per RFC 9114
pub const UniStreamType = enum(u64) {
    control = 0x00,
    push = 0x01,
    qpack_encoder = 0x02,
    qpack_decoder = 0x03,
    _,
};

/// HTTP/3 event types.
///
/// Request streams use the defer-until-FIN model: the Stack buffers
/// nothing and emits a single `request_ready` event once the stream's
/// FIN has been seen and the full HEADERS + optional DATA frames have
/// been parsed. There is no per-frame HeadersEvent / DataEvent — the
/// router is synchronous and wants complete requests.
pub const Event = union(enum) {
    /// Request complete — dispatch to the application handler.
    request_ready: RequestReadyEvent,
    /// SETTINGS received on the peer control stream.
    settings: SettingsEvent,
    /// GOAWAY received on the peer control stream.
    goaway: GoawayEvent,
    /// Stream-level error.
    stream_error: StreamErrorEvent,
};

/// Emitted exactly once per request, at FIN time, with the full
/// headers and body ready for dispatch.
///
/// Lifetime:
/// - `headers` slices point into the Stack's fixed-size owned storage
///   (`header_name_storage` / `header_value_storage`). They are valid
///   until the Stack's next `ingest()` call on this connection.
/// - `body` slices point into the Stack's per-packet owned storage
///   (`body_storage`), copied from the input so the slice survives
///   after the caller's input buffer (a handler-local decrypted STREAM
///   frame, or a Stream recv buffer) is reclaimed. Valid until the next
///   `resetPerPacketScratch` / `ingest()` on this Stack.
///
/// Both slices must be consumed / copied before the next `ingest()`
/// call on the same Stack.
pub const RequestReadyEvent = struct {
    stream_id: u64,
    headers: []const Header,
    body: []const u8,
};

pub const SettingsEvent = struct {
    qpack_max_table_capacity: u64,
    max_field_section_size: u64,
    qpack_blocked_streams: u64,
};

pub const GoawayEvent = struct {
    stream_id: u64,
};

pub const StreamErrorEvent = struct {
    stream_id: u64,
    error_code: u64,
};

/// Header field (reexport from qpack)
pub const Header = qpack.HeaderField;

/// Result of ingesting stream data
pub const IngestResult = struct {
    /// Bytes consumed from input
    consumed: usize,
    /// Events produced
    events: []Event,
    /// Need more data
    need_more: bool,
};

/// Maximum size of body data per DATA frame (16KB)
pub const MAX_DATA_FRAME_SIZE: usize = 16 * 1024;

/// Maximum concatenated body size for multi-DATA-frame requests (64KB)
pub const MAX_H3_BODY_CONCAT: usize = 64 * 1024;

/// Format current time as IMF-fixdate (RFC 9110 §5.6.7) for HTTP/3
fn formatImfDateHttp3(buf: *[29]u8) []const u8 {
    const day_names = [_][]const u8{ "Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed" };
    const month_names = [_][]const u8{ "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec" };
    const ts = clock.realtimeTimespec() orelse return "Thu, 01 Jan 1970 00:00:00 GMT";
    const epoch_secs: u64 = @intCast(ts.sec);
    const secs_per_day: u64 = 86400;
    var days = epoch_secs / secs_per_day;
    const day_secs = epoch_secs % secs_per_day;
    const hour = day_secs / 3600;
    const minute = (day_secs % 3600) / 60;
    const second = day_secs % 60;
    const wday = days % 7;
    var year: u64 = 1970;
    while (true) {
        const days_in_year: u64 = if (year % 4 == 0 and (year % 100 != 0 or year % 400 == 0)) 366 else 365;
        if (days < days_in_year) break;
        days -= days_in_year;
        year += 1;
    }
    const leap = (year % 4 == 0 and (year % 100 != 0 or year % 400 == 0));
    const month_days_arr = if (leap)
        [_]u64{ 31, 29, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31 }
    else
        [_]u64{ 31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31 };
    var month: usize = 0;
    while (month < 11) : (month += 1) {
        if (days < month_days_arr[month]) break;
        days -= month_days_arr[month];
    }
    const day = days + 1;
    _ = std.fmt.bufPrint(buf, "{s}, {d:0>2} {s} {d:0>4} {d:0>2}:{d:0>2}:{d:0>2} GMT", .{
        day_names[wday], day, month_names[month], year, hour, minute, second,
    }) catch return "Thu, 01 Jan 1970 00:00:00 GMT";
    return buf[0..29];
}

/// HTTP/3 Stack
pub const Stack = struct {
    allocator: std.mem.Allocator,
    /// QPACK decoder
    qpack_decoder: qpack.Decoder,
    /// QPACK encoder
    qpack_encoder: qpack.Encoder,
    /// Control stream ID (peer's)
    peer_control_stream: ?u64,
    /// Our control stream ID
    our_control_stream: ?u64,
    /// Peer's QPACK encoder stream
    peer_qpack_encoder: ?u64,
    /// Peer's QPACK decoder stream
    peer_qpack_decoder: ?u64,
    /// SETTINGS received from peer
    peer_settings_received: bool,
    /// Set to an H3/QPACK error code (the constants above) when the Stack
    /// detects a connection-level violation while ingesting peer data. The
    /// QUIC layer (Connection.processHttp3Stream) reads this after an ingest
    /// error and closes the connection with it. null means no H3 error.
    conn_error_code: ?u64 = null,
    /// Identifier of the most recent GOAWAY received from the peer. Per RFC
    /// 9114 §5.2 a later GOAWAY MUST NOT carry a larger identifier; a larger
    /// one is an H3_ID_ERROR. null until the first GOAWAY.
    peer_goaway_id: ?u64 = null,
    /// Our SETTINGS
    settings: Settings,
    /// Event buffer. `clearRetainingCapacity` is called once per QUIC
    /// packet by `quic.handler::processPacket::clearEvents` so the
    /// backing storage amortizes to zero per-packet allocation after
    /// the first few packets.
    events: std.ArrayList(Event),
    /// Decoded headers buffer (copied from decoder to ensure lifetime
    /// across QPACK decoder reuse). Fixed-size, instance-owned, no
    /// heap allocation on the request path.
    header_buf: [64]Header = undefined,
    /// Header name storage (for copied headers)
    header_name_storage: [64][256]u8 = undefined,
    /// Header value storage (for copied headers)
    header_value_storage: [64][4096]u8 = undefined,
    /// Number of headers currently stored
    header_count: usize = 0,
    /// Request body storage. `RequestReadyEvent.body` slices point here,
    /// not into the caller's input buffer — the input (a decrypted QUIC
    /// STREAM frame in a handler-local buffer, or a Stream recv buffer)
    /// is reclaimed before the event is dispatched. Like the header
    /// storage, bodies are APPENDED at `body_used` so multiple request
    /// streams in one QUIC packet hold stable slices simultaneously; the
    /// cursor resets once per packet via `resetPerPacketScratch`.
    body_storage: [MAX_H3_BODY_CONCAT]u8 = undefined,
    /// Bytes of `body_storage` currently in use (per-packet cursor).
    body_used: usize = 0,
    /// Bytes already consumed on each peer unidirectional stream. The handler
    /// does not consumeRead uni streams, so it re-delivers the whole stream
    /// buffer (including the leading stream-type byte) on every STREAM frame.
    /// These cursors let us parse only the new tail, so the type byte is seen
    /// once and already-processed frames (e.g. SETTINGS) are not re-parsed.
    control_consumed: usize = 0,
    qpack_enc_consumed: usize = 0,
    qpack_dec_consumed: usize = 0,
    /// Is server?
    is_server: bool,
    /// Cached IMF-fixdate string for the Date response header,
    /// refreshed once per Unix epoch second. Mirrors h1's
    /// Server.getCachedDate pattern. Saves ~100 cycles per response
    /// on the h3 response path.
    cached_date: [29]u8 = undefined,
    cached_date_epoch: u64 = 0,

    pub const Settings = struct {
        // Our QPACK encoder doesn't use the dynamic table yet (everything
        // is static-or-literal), so advertise 0 capacity / 0 blocked streams.
        // Until we wire up dynamic-table support, advertising non-zero
        // values would mislead the peer.
        qpack_max_table_capacity: u64 = 0,
        max_field_section_size: u64 = 16384,
        qpack_blocked_streams: u64 = 0,
    };

    pub fn init(allocator: std.mem.Allocator, is_server: bool) Stack {
        return .{
            .allocator = allocator,
            // Decoder capacity matches our advertised
            // SETTINGS_QPACK_MAX_TABLE_CAPACITY. Advertising 0 and
            // initializing at 4096 is a latent bug — a peer can
            // ignore SETTINGS and still get us to accept inserts
            // up to 4096 bytes. With max_allowed_capacity = 0 at
            // decoder init, `processEncoderStream` rejects any
            // insert/duplicate instruction and any `Set Capacity`
            // with a non-zero value.
            .qpack_decoder = qpack.Decoder.init(0),
            .qpack_encoder = qpack.Encoder.init(4096),
            .peer_control_stream = null,
            .our_control_stream = null,
            .peer_qpack_encoder = null,
            .peer_qpack_decoder = null,
            .peer_settings_received = false,
            .settings = .{},
            .events = .empty,
            .is_server = is_server,
        };
    }

    /// Copy decoded request headers into the Stack's fixed-size owned
    /// storage and return a slice of the copied headers.
    ///
    /// Headers are APPENDED at `header_count`, not overwritten — this
    /// lets multiple concurrent request streams in a single QUIC packet
    /// each hold stable slices at the same time. The counter is reset
    /// to 0 once per packet by the handler via `clearEvents`, after the
    /// previous packet's events have been fully dispatched.
    fn copyHeaders(self: *Stack, headers: []const Header) Error![]const Header {
        const start = self.header_count;
        for (headers) |hdr| {
            if (self.header_count >= self.header_buf.len) return error.BufferTooSmall;
            if (hdr.name.len > self.header_name_storage[0].len) return error.BufferTooSmall;
            if (hdr.value.len > self.header_value_storage[0].len) return error.BufferTooSmall;

            const idx = self.header_count;
            @memcpy(self.header_name_storage[idx][0..hdr.name.len], hdr.name);
            @memcpy(self.header_value_storage[idx][0..hdr.value.len], hdr.value);

            self.header_buf[idx] = .{
                .name = self.header_name_storage[idx][0..hdr.name.len],
                .value = self.header_value_storage[idx][0..hdr.value.len],
            };
            self.header_count += 1;
        }

        return self.header_buf[start..self.header_count];
    }

    /// Reset the per-packet header scratch counter. Called by the
    /// handler from `clearEvents` once per packet, simultaneously with
    /// `events.clearRetainingCapacity()`, so every `events[i].headers`
    /// slice stays stable for the full duration of the packet's
    /// dispatch loop.
    pub fn resetPerPacketScratch(self: *Stack) void {
        self.header_count = 0;
        self.body_used = 0;
    }

    pub fn deinit(self: *Stack) void {
        self.events.deinit(self.allocator);
        // qpack encoder/decoder use fixed-size internal storage, no deinit needed
    }

    /// Determine stream type from stream ID
    pub fn getStreamType(self: *Stack, stream_id: u64) StreamType {
        // Client-initiated bidirectional: 0, 4, 8, ... (stream_id % 4 == 0)
        // Server-initiated bidirectional: 1, 5, 9, ... (stream_id % 4 == 1)
        // Client-initiated unidirectional: 2, 6, 10, ... (stream_id % 4 == 2)
        // Server-initiated unidirectional: 3, 7, 11, ... (stream_id % 4 == 3)

        const initiator = stream_id & 0x01;
        const direction = (stream_id >> 1) & 0x01;

        // Bidirectional streams are request streams
        if (direction == 0) {
            return .request;
        }

        // Unidirectional streams - check special stream IDs
        if (self.peer_control_stream) |ctrl| {
            if (stream_id == ctrl) return .control;
        }
        if (self.peer_qpack_encoder) |enc| {
            if (stream_id == enc) return .qpack_encoder;
        }
        if (self.peer_qpack_decoder) |dec| {
            if (stream_id == dec) return .qpack_decoder;
        }

        // Unknown unidirectional (need to read type byte)
        _ = initiator;
        return .unknown;
    }

    /// Process incoming stream data
    pub fn ingest(
        self: *Stack,
        stream_id: u64,
        data: []const u8,
        end_stream: bool,
    ) Error!IngestResult {
        // NOTE: events are cleared once per QUIC packet by the caller
        // (quic.handler::processPacket → clearEvents). Do NOT clear here:
        // a single packet may contain multiple STREAM frames (e.g.
        // h2load sends the request stream + 3 client uni streams in one
        // packet), and clearing on each ingest call would clobber the
        // events from the earlier frames before processPacket can return
        // them to the caller.

        const stream_type = self.getStreamType(stream_id);

        // RFC 9114 §6.2.1 / RFC 9204 §4.2: the control, QPACK encoder, and
        // QPACK decoder streams are critical and must stay open for the life
        // of the connection. The peer closing one (a FIN on a subsequent
        // frame of an already-classified critical stream) is a connection
        // error of type H3_CLOSED_CRITICAL_STREAM. Request streams FIN
        // normally and are excluded; the first-frame-with-FIN case is handled
        // in the per-type dispatch below.
        if (end_stream and (stream_type == .control or
            stream_type == .qpack_encoder or stream_type == .qpack_decoder))
        {
            self.conn_error_code = H3_CLOSED_CRITICAL_STREAM;
            return error.ConnectionError;
        }

        switch (stream_type) {
            .request => {
                return self.processRequestStream(stream_id, data, end_stream);
            },
            .control => {
                const start = @min(self.control_consumed, data.len);
                const res = try self.processControlStream(data[start..]);
                self.control_consumed += res.consumed;
                return .{ .consumed = self.control_consumed, .events = res.events, .need_more = res.need_more };
            },
            .unknown => {
                // First byte is stream type
                if (data.len == 0) {
                    return .{ .consumed = 0, .events = &.{}, .need_more = true };
                }

                const uni_type = frame.decodeVarint(data) catch {
                    return error.InvalidFrame;
                };

                switch (@as(UniStreamType, @enumFromInt(uni_type.value))) {
                    .control => {
                        // RFC 9114 §6.2.1: "Only one control stream per peer
                        // is permitted; receipt of a second stream claiming
                        // to be a control stream MUST be treated as a
                        // connection error of type H3_STREAM_CREATION_ERROR."
                        if (self.peer_control_stream) |existing| {
                            if (existing != stream_id) {
                                self.conn_error_code = H3_STREAM_CREATION_ERROR;
                                return error.ConnectionError;
                            }
                        }
                        // A control stream opened and immediately closed (FIN
                        // on its first frame) is H3_CLOSED_CRITICAL_STREAM.
                        if (end_stream) {
                            self.conn_error_code = H3_CLOSED_CRITICAL_STREAM;
                            return error.ConnectionError;
                        }
                        self.peer_control_stream = stream_id;
                        self.control_consumed = uni_type.len;
                        const res = try self.processControlStream(data[uni_type.len..]);
                        self.control_consumed += res.consumed;
                        return .{ .consumed = self.control_consumed, .events = res.events, .need_more = res.need_more };
                    },
                    .qpack_encoder => {
                        // RFC 9204 §4.2: "Only one encoder stream and one
                        // decoder stream of each type is permitted in each
                        // direction; receipt of a second instance of either
                        // stream type MUST be treated as a connection error
                        // of type H3_STREAM_CREATION_ERROR."
                        if (self.peer_qpack_encoder) |existing| {
                            if (existing != stream_id) {
                                self.conn_error_code = H3_STREAM_CREATION_ERROR;
                                return error.ConnectionError;
                            }
                        }
                        if (end_stream) {
                            self.conn_error_code = H3_CLOSED_CRITICAL_STREAM;
                            return error.ConnectionError;
                        }
                        self.peer_qpack_encoder = stream_id;
                        // Process encoder stream instructions (updates our decoder's table)
                        self.qpack_enc_consumed = uni_type.len;
                        const res = try self.processQpackEncoderStream(data[uni_type.len..]);
                        self.qpack_enc_consumed += res.consumed;
                        return .{ .consumed = self.qpack_enc_consumed, .events = res.events, .need_more = res.need_more };
                    },
                    .qpack_decoder => {
                        // RFC 9204 §4.2: see qpack_encoder comment above.
                        if (self.peer_qpack_decoder) |existing| {
                            if (existing != stream_id) {
                                self.conn_error_code = H3_STREAM_CREATION_ERROR;
                                return error.ConnectionError;
                            }
                        }
                        if (end_stream) {
                            self.conn_error_code = H3_CLOSED_CRITICAL_STREAM;
                            return error.ConnectionError;
                        }
                        self.peer_qpack_decoder = stream_id;
                        // Process decoder stream instructions (acknowledgments to our encoder)
                        self.qpack_dec_consumed = uni_type.len;
                        const res = try self.processQpackDecoderStream(data[uni_type.len..]);
                        self.qpack_dec_consumed += res.consumed;
                        return .{ .consumed = self.qpack_dec_consumed, .events = res.events, .need_more = res.need_more };
                    },
                    .push => {
                        // RFC 9114 §6.2.2: push streams are server-initiated.
                        // A server that receives one (a client-opened push
                        // stream) MUST treat it as a connection error of type
                        // H3_STREAM_CREATION_ERROR.
                        if (self.is_server) {
                            self.conn_error_code = H3_STREAM_CREATION_ERROR;
                            return error.ConnectionError;
                        }
                        return .{ .consumed = data.len, .events = &.{}, .need_more = false };
                    },
                    _ => {
                        // Unknown (reserved / grease) stream type: discard the
                        // stream's data per RFC 9114 §6.2 and §9.
                        return .{ .consumed = data.len, .events = &.{}, .need_more = false };
                    },
                }
            },
            .qpack_encoder => {
                const start = @min(self.qpack_enc_consumed, data.len);
                const res = try self.processQpackEncoderStream(data[start..]);
                self.qpack_enc_consumed += res.consumed;
                return .{ .consumed = self.qpack_enc_consumed, .events = res.events, .need_more = res.need_more };
            },
            .qpack_decoder => {
                const start = @min(self.qpack_dec_consumed, data.len);
                const res = try self.processQpackDecoderStream(data[start..]);
                self.qpack_dec_consumed += res.consumed;
                return .{ .consumed = self.qpack_dec_consumed, .events = res.events, .need_more = res.need_more };
            },
            .push => {
                // Push streams (server to client only) - consume
                return .{ .consumed = data.len, .events = &.{}, .need_more = false };
            },
        }
    }

    /// Process a request stream using the defer-until-FIN model.
    ///
    /// Design notes:
    /// - If `end_stream == false`, nothing is buffered and nothing is
    ///   emitted. Partial request streams must be held by the caller
    ///   (PR B wires this up via `stream.Stream.read()`/`consumeRead()`
    ///   in the handler). For single-STREAM-frame requests — which is
    ///   the overwhelming majority of real-world h3 GET traffic —
    ///   the entire request arrives in one `ingest` call with
    ///   `end_stream` already true, and this path is the fast path.
    /// - On FIN: parse all h3 frames in one linear pass, QPACK-decode
    ///   the HEADERS into the Stack's fixed-size owned header storage,
    ///   capture the DATA frame payload (if any) as a direct slice
    ///   into the caller's input, and emit one `RequestReadyEvent`.
    /// - DATA frame payloads (single or multiple) are copied into the
    ///   Stack's per-packet `body_storage` so the emitted
    ///   `RequestReadyEvent.body` outlives the caller's input buffer,
    ///   which is reclaimed before dispatch.
    /// - Zero heap allocations on the hot path: no hashmap, no
    ///   ArrayList grow past capacity after warmup, no slab acquire.
    ///   The only allocations are the `self.events.append` calls,
    ///   which amortize to zero via `clearRetainingCapacity` called
    ///   once per QUIC packet by the handler.
    /// Validate a decoded HTTP/3 request header set per RFC 9114 §4.1.2, §4.2
    /// and §4.3.1. Returns the H3 error code the connection should close with,
    /// or null when the request is well-formed. All malformations map to
    /// H3_MESSAGE_ERROR: duplicate / missing / prohibited pseudo-headers, a
    /// pseudo-header after a regular field, an uppercase field name, a
    /// connection-specific field, or a `te` value other than "trailers".
    fn validateRequestHeaders(headers: []const Header) ?u64 {
        var seen_regular = false;
        var have_method = false;
        var have_scheme = false;
        var have_path = false;
        var have_authority = false;
        var method_is_connect = false;

        for (headers) |h| {
            if (h.name.len == 0) return H3_MESSAGE_ERROR;

            if (h.name[0] == ':') {
                // Pseudo-headers MUST precede all regular fields (§4.3.1).
                if (seen_regular) return H3_MESSAGE_ERROR;
                if (std.mem.eql(u8, h.name, ":method")) {
                    if (have_method) return H3_MESSAGE_ERROR;
                    have_method = true;
                    method_is_connect = std.mem.eql(u8, h.value, "CONNECT");
                } else if (std.mem.eql(u8, h.name, ":scheme")) {
                    if (have_scheme) return H3_MESSAGE_ERROR;
                    have_scheme = true;
                } else if (std.mem.eql(u8, h.name, ":path")) {
                    if (have_path) return H3_MESSAGE_ERROR;
                    have_path = true;
                } else if (std.mem.eql(u8, h.name, ":authority")) {
                    if (have_authority) return H3_MESSAGE_ERROR;
                    have_authority = true;
                } else {
                    // Unknown request pseudo-header, or a response-only one
                    // such as :status. Either is prohibited on a request.
                    return H3_MESSAGE_ERROR;
                }
                continue;
            }

            seen_regular = true;

            // Field names MUST be lowercase in HTTP/3 (§4.2).
            for (h.name) |c| {
                if (c >= 'A' and c <= 'Z') return H3_MESSAGE_ERROR;
            }

            // Connection-specific header fields are prohibited (§4.2).
            if (std.mem.eql(u8, h.name, "connection") or
                std.mem.eql(u8, h.name, "keep-alive") or
                std.mem.eql(u8, h.name, "proxy-connection") or
                std.mem.eql(u8, h.name, "transfer-encoding") or
                std.mem.eql(u8, h.name, "upgrade"))
            {
                return H3_MESSAGE_ERROR;
            }
            // The only permitted value of the TE header field is "trailers".
            if (std.mem.eql(u8, h.name, "te") and !std.mem.eql(u8, h.value, "trailers")) {
                return H3_MESSAGE_ERROR;
            }
        }

        // Mandatory pseudo-headers (§4.3.1). CONNECT omits :scheme and :path
        // and instead requires :authority, which real clients always send.
        if (!have_method) return H3_MESSAGE_ERROR;
        if (!method_is_connect and (!have_scheme or !have_path)) return H3_MESSAGE_ERROR;

        return null;
    }

    /// Validate the parameters of a peer SETTINGS frame per RFC 9114 §7.2.4.1
    /// and §11.2.2. Returns H3_SETTINGS_ERROR when a parameter uses an HTTP/2-only
    /// identifier (0x02..0x05, reserved in HTTP/3) or when any identifier is
    /// repeated within the frame; null when every parameter is acceptable.
    fn validateSettings(params: []const frame.SettingsParam) ?u64 {
        for (params, 0..) |p, i| {
            // HTTP/2 SETTINGS identifiers with no HTTP/3 meaning are reserved
            // and MUST NOT appear: ENABLE_PUSH (0x2), MAX_CONCURRENT_STREAMS
            // (0x3), INITIAL_WINDOW_SIZE (0x4), MAX_FRAME_SIZE (0x5). Note 0x6
            // is MAX_FIELD_SECTION_SIZE in HTTP/3 and is allowed.
            if (p.id >= 0x02 and p.id <= 0x05) return H3_SETTINGS_ERROR;
            // A given identifier MUST NOT occur more than once.
            var j: usize = 0;
            while (j < i) : (j += 1) {
                if (params[j].id == p.id) return H3_SETTINGS_ERROR;
            }
        }
        return null;
    }

    fn processRequestStream(
        self: *Stack,
        stream_id: u64,
        data: []const u8,
        end_stream: bool,
    ) Error!IngestResult {
        // Defer-until-FIN. Partial request streams wait.
        if (!end_stream) {
            return .{
                .consumed = 0,
                .events = self.events.items,
                .need_more = true,
            };
        }

        var owned_headers: []const Header = &.{};
        var have_headers = false;
        // Bodies are copied into the Stack's per-packet body_storage so the
        // emitted slice survives the caller's input buffer. Append at the
        // shared cursor; multiple request streams in one packet coexist.
        const body_start = self.body_used;

        var offset: usize = 0;
        while (offset < data.len) {
            const parse_result = frame.parseFrame(data[offset..], self.allocator) catch |err| {
                // On FIN we expect the stream's h3 frames to parse
                // completely. A short read here means the peer
                // terminated the stream mid-frame.
                switch (err) {
                    error.UnexpectedEnd => return error.InvalidFrame,
                    else => return error.InvalidFrame,
                }
            };
            offset += parse_result.consumed;

            switch (parse_result.frame) {
                .headers => |hdr| {
                    const decoded = self.qpack_decoder.decode(hdr.encoded_headers) catch {
                        // RFC 9204 §8.3: a field section that cannot be decoded
                        // is a QPACK_DECOMPRESSION_FAILED connection error.
                        self.conn_error_code = QPACK_DECOMPRESSION_FAILED;
                        return error.QpackError;
                    };
                    owned_headers = try self.copyHeaders(decoded);
                    // RFC 9114 §4.1.2 / §4.3.1: reject a malformed request before
                    // it reaches the router. Only the first HEADERS frame carries
                    // the request message; a later HEADERS frame is trailers.
                    if (!have_headers) {
                        if (validateRequestHeaders(owned_headers)) |h3_code| {
                            self.conn_error_code = h3_code;
                            return error.ConnectionError;
                        }
                    }
                    have_headers = true;
                },
                .data => |d| {
                    // RFC 9114 §4.1: a DATA frame that arrives before any HEADERS
                    // frame on a request stream is an H3_FRAME_UNEXPECTED
                    // connection error.
                    if (!have_headers) {
                        self.conn_error_code = H3_FRAME_UNEXPECTED;
                        return error.ConnectionError;
                    }
                    if (self.body_used + d.data.len > self.body_storage.len) return error.BufferTooSmall;
                    @memcpy(self.body_storage[self.body_used..][0..d.data.len], d.data);
                    self.body_used += d.data.len;
                },
                else => {
                    // Ignore trailers, reserved/grease frame types, and
                    // cancel_push on the request stream. A stricter
                    // implementation would reject some of these per
                    // RFC 9114 §7.2, but leaving them as no-ops is
                    // compliant (frames the recipient does not
                    // understand MUST be discarded).
                },
            }
        }

        if (!have_headers) {
            // A request stream that ended without a HEADERS frame is
            // malformed.
            return error.InvalidFrame;
        }

        const final_body = self.body_storage[body_start..self.body_used];
        self.events.append(self.allocator, .{
            .request_ready = .{
                .stream_id = stream_id,
                .headers = owned_headers,
                .body = final_body,
            },
        }) catch return error.BufferTooSmall;

        return .{
            .consumed = offset,
            .events = self.events.items,
            .need_more = false,
        };
    }

    fn processControlStream(self: *Stack, data: []const u8) Error!IngestResult {
        var offset: usize = 0;

        while (offset < data.len) {
            const remaining = data[offset..];
            const parse_result = frame.parseFrame(remaining, self.allocator) catch |err| {
                switch (err) {
                    error.UnexpectedEnd => {
                        return .{
                            .consumed = offset,
                            .events = self.events.items,
                            .need_more = true,
                        };
                    },
                    else => return error.InvalidFrame,
                }
            };

            offset += parse_result.consumed;

            // RFC 9114 §6.2.1 / §7.2.4.2: the SETTINGS frame MUST be the first
            // frame on the control stream. Any other frame type received before
            // SETTINGS is a connection error of type H3_MISSING_SETTINGS. (The
            // DATA/HEADERS/PUSH_PROMISE frame-type rule below is more specific
            // and h3spec sends a valid SETTINGS before exercising it.)
            if (std.meta.activeTag(parse_result.frame) != .settings and !self.peer_settings_received) {
                self.conn_error_code = H3_MISSING_SETTINGS;
                return error.ConnectionError;
            }

            switch (parse_result.frame) {
                .settings => |s| {
                    // RFC 9114 §7.2.4: a second SETTINGS frame on the control
                    // stream is a connection error of type H3_FRAME_UNEXPECTED.
                    if (self.peer_settings_received) {
                        self.conn_error_code = H3_FRAME_UNEXPECTED;
                        return error.ConnectionError;
                    }

                    // RFC 9114 §7.2.4.1 / §11.2.2: reject HTTP/2-only setting
                    // identifiers and any duplicated identifier (H3_SETTINGS_ERROR).
                    if (validateSettings(s.getParams())) |code| {
                        self.conn_error_code = code;
                        return error.ConnectionError;
                    }

                    var event = SettingsEvent{
                        .qpack_max_table_capacity = 0,
                        .max_field_section_size = 16384,
                        .qpack_blocked_streams = 0,
                    };

                    for (s.getParams()) |param| {
                        switch (@as(frame.SettingsId, @enumFromInt(param.id))) {
                            .qpack_max_table_capacity => event.qpack_max_table_capacity = param.value,
                            .max_field_section_size => event.max_field_section_size = param.value,
                            .qpack_blocked_streams => event.qpack_blocked_streams = param.value,
                            else => {},
                        }
                    }

                    self.peer_settings_received = true;
                    self.events.append(self.allocator,.{ .settings = event }) catch return error.BufferTooSmall;
                },
                .data, .headers, .push_promise => {
                    // RFC 9114 §7.2.1 / §7.2.2 / §7.2.5: DATA, HEADERS, and
                    // PUSH_PROMISE frames are not permitted on the control
                    // stream. Receipt MUST be treated as a connection error
                    // of type H3_FRAME_UNEXPECTED.
                    self.conn_error_code = H3_FRAME_UNEXPECTED;
                    return error.ConnectionError;
                },
                .goaway => |g| {
                    // RFC 9114 §5.2: a GOAWAY identifier MUST NOT be larger
                    // than any previously received; a larger one is H3_ID_ERROR.
                    if (self.peer_goaway_id) |prev| {
                        if (g.stream_id > prev) {
                            self.conn_error_code = H3_ID_ERROR;
                            return error.ConnectionError;
                        }
                    }
                    self.peer_goaway_id = g.stream_id;
                    self.events.append(self.allocator,.{
                        .goaway = .{ .stream_id = g.stream_id },
                    }) catch return error.BufferTooSmall;
                },
                .cancel_push, .max_push_id, .unknown => {
                    // After SETTINGS, unknown / reserved frame types are allowed
                    // for greasing (§7.2.8) and silently ignored; cancel_push and
                    // max_push_id are valid control-stream frames that we do not
                    // forward (swerver advertises no push support).
                },
            }
        }

        return .{
            .consumed = offset,
            .events = self.events.items,
            .need_more = false,
        };
    }

    /// Process QPACK encoder stream (updates our decoder's dynamic table)
    fn processQpackEncoderStream(self: *Stack, data: []const u8) Error!IngestResult {
        if (data.len == 0) {
            return .{ .consumed = 0, .events = &.{}, .need_more = true };
        }

        const result = self.qpack_decoder.processEncoderStream(data) catch {
            // RFC 9204 §8.3: an error processing an encoder-stream instruction
            // (e.g. a Set Dynamic Table Capacity above the limit we advertised)
            // is a connection error of type QPACK_ENCODER_STREAM_ERROR.
            self.conn_error_code = QPACK_ENCODER_STREAM_ERROR;
            return error.QpackError;
        };

        return .{
            .consumed = result.consumed,
            .events = &.{},
            .need_more = false,
        };
    }

    /// Process QPACK decoder stream (acknowledgments for our encoder)
    fn processQpackDecoderStream(self: *Stack, data: []const u8) Error!IngestResult {
        if (data.len == 0) {
            return .{ .consumed = 0, .events = &.{}, .need_more = true };
        }

        _ = self.qpack_encoder.processDecoderStream(data) catch {
            // RFC 9204 §8.3: an invalid decoder-stream instruction (e.g. an
            // Insert Count Increment of 0) is a connection error of type
            // QPACK_DECODER_STREAM_ERROR.
            self.conn_error_code = QPACK_DECODER_STREAM_ERROR;
            return error.QpackError;
        };

        return .{
            .consumed = data.len,
            .events = &.{},
            .need_more = false,
        };
    }

    /// Encode an HTTP/3 response
    /// For large bodies, this splits into multiple DATA frames (max 16KB each)
    pub fn encodeResponse(
        self: *Stack,
        buf: []u8,
        status: u16,
        headers: []const Header,
        body: ?[]const u8,
    ) Error!usize {
        var offset: usize = 0;

        // Build header array with :status pseudo-header first.
        // RFC 9114 §4.2: HTTP/3 field names MUST be lowercase. We
        // normalize here so application code can use canonical mixed
        // case ("Content-Type") without breaking interop.
        var all_headers: [66]Header = undefined;
        var status_buf: [3]u8 = undefined;
        _ = std.fmt.bufPrint(&status_buf, "{d}", .{status}) catch {
            return error.BufferTooSmall;
        };

        // Per-header lowercase name buffer (max 64 headers × 64 bytes/name).
        // 4 KB total — sized for typical response header sets.
        var name_storage: [64][64]u8 = undefined;
        var name_storage_idx: usize = 0;

        all_headers[0] = .{ .name = ":status", .value = &status_buf };
        // RFC 9110 §6.3: Suppress content-length for 1xx/204/304 (no message body)
        const suppress_body = (status >= 100 and status < 200) or status == 204 or status == 304;
        var header_count: usize = 1;
        for (headers) |h| {
            if (suppress_body and std.ascii.eqlIgnoreCase(h.name, "content-length")) continue;
            const lc_name = lowercaseName(&name_storage, &name_storage_idx, h.name) catch {
                return error.BufferTooSmall;
            };
            all_headers[header_count] = .{ .name = lc_name, .value = h.value };
            header_count += 1;
        }
        // RFC 9110 §6.6.1: Origin servers MUST send Date header (except 1xx).
        // Served from the per-Stack cache; refreshed once per Unix
        // epoch second. An earlier version called formatImfDateHttp3
        // on every response, costing ~100 cycles per request for
        // modular arithmetic over the Unix timestamp.
        if (status >= 200) {
            const date_str = self.getCachedDate();
            all_headers[header_count] = .{ .name = "date", .value = date_str };
            header_count += 1;
        }

        // Encode headers with QPACK
        var qpack_buf: [4096]u8 = undefined;
        const qpack_len = self.qpack_encoder.encode(&qpack_buf, all_headers[0..header_count]) catch {
            return error.QpackError;
        };

        // Write HEADERS frame
        offset += frame.writeHeadersFrame(buf[offset..], qpack_buf[0..qpack_len]) catch {
            return error.BufferTooSmall;
        };

        // RFC 9110 §6.3: 1xx/204/304 MUST NOT contain a message body
        if (suppress_body) return offset;

        // Write DATA frame(s) if body present - chunk large bodies
        if (body) |b| {
            var body_offset: usize = 0;
            while (body_offset < b.len) {
                const chunk_size = @min(b.len - body_offset, MAX_DATA_FRAME_SIZE);
                const chunk = b[body_offset .. body_offset + chunk_size];

                offset += frame.writeDataFrame(buf[offset..], chunk) catch {
                    return error.BufferTooSmall;
                };

                body_offset += chunk_size;
            }
        }

        return offset;
    }

    /// Response encoder for streaming large responses
    /// Returns chunks that can be sent incrementally
    pub const ResponseEncoder = struct {
        stack: *Stack,
        body: []const u8,
        body_offset: usize,
        headers_sent: bool,
        status: u16,
        headers: []const Header,

        pub fn init(stack: *Stack, status: u16, headers: []const Header, body: []const u8) ResponseEncoder {
            return .{
                .stack = stack,
                .body = body,
                .body_offset = 0,
                .headers_sent = false,
                .status = status,
                .headers = headers,
            };
        }

        /// Encode the next chunk into the buffer
        /// Returns bytes written, or 0 if done
        pub fn next(self: *ResponseEncoder, buf: []u8) Error!usize {
            var offset: usize = 0;

            // Send headers first
            if (!self.headers_sent) {
                var all_headers: [66]Header = undefined;
                var status_buf: [3]u8 = undefined;
                _ = std.fmt.bufPrint(&status_buf, "{d}", .{self.status}) catch {
                    return error.BufferTooSmall;
                };

                const suppress_body = (self.status >= 100 and self.status < 200) or self.status == 204 or self.status == 304;
                all_headers[0] = .{ .name = ":status", .value = &status_buf };
                var name_storage: [64][64]u8 = undefined;
                var name_storage_idx: usize = 0;
                var header_count: usize = 1;
                for (self.headers) |h| {
                    if (suppress_body and std.ascii.eqlIgnoreCase(h.name, "content-length")) continue;
                    const lc_name = lowercaseName(&name_storage, &name_storage_idx, h.name) catch {
                        return error.BufferTooSmall;
                    };
                    all_headers[header_count] = .{ .name = lc_name, .value = h.value };
                    header_count += 1;
                }
                // RFC 9110 §6.6.1: Date header (except 1xx).
                // Uses the Stack's per-second cached date — same
                // path the main encodeResponse takes.
                if (self.status >= 200) {
                    const date_str = self.stack.getCachedDate();
                    all_headers[header_count] = .{ .name = "date", .value = date_str };
                    header_count += 1;
                }

                var qpack_buf: [4096]u8 = undefined;
                const qpack_len = self.stack.qpack_encoder.encode(&qpack_buf, all_headers[0..header_count]) catch {
                    return error.QpackError;
                };

                offset += frame.writeHeadersFrame(buf[offset..], qpack_buf[0..qpack_len]) catch {
                    return error.BufferTooSmall;
                };

                self.headers_sent = true;
                if (suppress_body) return offset;
            }

            // Send body chunk if there's more body
            if (self.body_offset < self.body.len) {
                const chunk_size = @min(self.body.len - self.body_offset, MAX_DATA_FRAME_SIZE);
                const chunk = self.body[self.body_offset .. self.body_offset + chunk_size];

                offset += frame.writeDataFrame(buf[offset..], chunk) catch {
                    return error.BufferTooSmall;
                };

                self.body_offset += chunk_size;
            }

            return offset;
        }

        /// Check if encoding is complete
        pub fn isDone(self: *const ResponseEncoder) bool {
            return self.headers_sent and self.body_offset >= self.body.len;
        }

        /// Get remaining body bytes
        pub fn remainingBytes(self: *const ResponseEncoder) usize {
            return self.body.len - self.body_offset;
        }
    };

    /// Build initial SETTINGS frame for our control stream
    pub fn buildSettings(self: *Stack, buf: []u8) Error!usize {
        const params = [_]frame.SettingsParam{
            .{ .id = @intFromEnum(frame.SettingsId.qpack_max_table_capacity), .value = self.settings.qpack_max_table_capacity },
            .{ .id = @intFromEnum(frame.SettingsId.max_field_section_size), .value = self.settings.max_field_section_size },
            .{ .id = @intFromEnum(frame.SettingsId.qpack_blocked_streams), .value = self.settings.qpack_blocked_streams },
        };

        return frame.writeSettingsFrame(buf, &params) catch error.BufferTooSmall;
    }

    /// Return the cached IMF-fixdate string, refreshing once per
    /// Unix epoch second. Used by `encodeResponse` to stamp every
    /// 2xx/3xx/4xx/5xx response with a Date header without paying
    /// the modular-arithmetic cost on every request. Equivalent to
    /// `Server.getCachedDate` in h1/h2 but lives on the Stack so
    /// every QUIC connection carries its own tiny (37-byte) cache.
    pub fn getCachedDate(self: *Stack) []const u8 {
        const ts = clock.realtimeTimespec() orelse return "Thu, 01 Jan 1970 00:00:00 GMT";
        const epoch_secs: u64 = @intCast(ts.sec);
        if (epoch_secs != self.cached_date_epoch) {
            _ = formatImfDateHttp3(&self.cached_date);
            self.cached_date_epoch = epoch_secs;
        }
        return self.cached_date[0..29];
    }
};

// Tests
test "stack initialization" {
    const allocator = std.testing.allocator;
    var stack = Stack.init(allocator, true);
    defer stack.deinit();

    try std.testing.expect(stack.peer_control_stream == null);
    try std.testing.expect(!stack.peer_settings_received);
}

test "stream type detection" {
    const allocator = std.testing.allocator;
    var stack = Stack.init(allocator, true);
    defer stack.deinit();

    // Client-initiated bidirectional (request stream)
    try std.testing.expectEqual(StreamType.request, stack.getStreamType(0));
    try std.testing.expectEqual(StreamType.request, stack.getStreamType(4));

    // Server-initiated bidirectional (request stream)
    try std.testing.expectEqual(StreamType.request, stack.getStreamType(1));

    // Client-initiated unidirectional
    try std.testing.expectEqual(StreamType.unknown, stack.getStreamType(2));
}

test "encode response" {
    const allocator = std.testing.allocator;
    var stack = Stack.init(allocator, true);
    defer stack.deinit();

    var buf: [4096]u8 = undefined;

    const headers = [_]Header{
        .{ .name = "content-type", .value = "text/plain" },
    };

    const len = try stack.encodeResponse(&buf, 200, &headers, "Hello");
    try std.testing.expect(len > 0);
}

test "encode response: lowercases header field names (RFC 9114 §4.2)" {
    const allocator = std.testing.allocator;
    var stack = Stack.init(allocator, true);
    defer stack.deinit();

    var buf: [4096]u8 = undefined;

    // Application code returns mixed-case names — encoder must lowercase
    // them before QPACK encoding. Without this, ngtcp2/curl close the
    // connection with INTERNAL_ERROR after parsing the HEADERS frame.
    //
    // Note: well-known names like "content-type" hit the QPACK static
    // table and are encoded as an index, so they don't appear as literal
    // bytes in the output. We use a non-standard "X-Custom-Header" name
    // that goes through the literal-name encoding path so we can grep
    // for the actual ASCII bytes in the encoded HEADERS frame.
    const headers = [_]Header{
        .{ .name = "Content-Type", .value = "application/json" },
        .{ .name = "X-Custom-Header", .value = "value" },
    };

    const len = try stack.encodeResponse(&buf, 200, &headers, "{}");
    try std.testing.expect(len > 0);

    const encoded = buf[0..len];
    try std.testing.expect(std.mem.indexOf(u8, encoded, "x-custom-header") != null);
    try std.testing.expectEqual(@as(?usize, null), std.mem.indexOf(u8, encoded, "X-Custom-Header"));
}

test "encode response: preserves :status pseudo-header literal" {
    const allocator = std.testing.allocator;
    var stack = Stack.init(allocator, true);
    defer stack.deinit();

    var buf: [4096]u8 = undefined;
    const headers = [_]Header{};
    const len = try stack.encodeResponse(&buf, 200, &headers, null);
    try std.testing.expect(len > 0);
    // :status 200 maps to QPACK static table index 25 → encoded as 0xd9
    // (indexed field line, static, T=1, idx=25 fits in 6-bit prefix).
    // We don't assert exact bytes since the encoder may pick different
    // forms — but the response should not contain a literal ":status"
    // string because static-table indexing replaces it.
    const encoded = buf[0..len];
    try std.testing.expectEqual(@as(?usize, null), std.mem.indexOf(u8, encoded, ":status"));
}

test "build settings" {
    const allocator = std.testing.allocator;
    var stack = Stack.init(allocator, true);
    defer stack.deinit();

    var buf: [256]u8 = undefined;
    const len = try stack.buildSettings(&buf);
    try std.testing.expect(len > 0);
}

// Build a valid control-stream prologue: [uni_type=0x00] [SETTINGS frame].
// The returned length includes both the 1-byte uni-stream type and the
// full SETTINGS frame encoding.
fn encodeControlStreamPrologue(buf: []u8) !usize {
    buf[0] = 0x00; // UniStreamType.control
    const params = [_]frame.SettingsParam{
        .{ .id = @intFromEnum(frame.SettingsId.qpack_max_table_capacity), .value = 0 },
        .{ .id = @intFromEnum(frame.SettingsId.max_field_section_size), .value = 16384 },
        .{ .id = @intFromEnum(frame.SettingsId.qpack_blocked_streams), .value = 0 },
    };
    const settings_len = try frame.writeSettingsFrame(buf[1..], &params);
    return 1 + settings_len;
}

test "ingest: duplicate peer control stream rejected (RFC 9114 §6.2.1)" {
    const allocator = std.testing.allocator;
    var stack = Stack.init(allocator, true);
    defer stack.deinit();

    var buf: [256]u8 = undefined;
    const total = try encodeControlStreamPrologue(&buf);

    // First control stream on client uni stream 2: accepted.
    _ = try stack.ingest(2, buf[0..total], false);
    try std.testing.expectEqual(@as(?u64, 2), stack.peer_control_stream);

    // Second "control stream" on a different uni stream ID must be
    // rejected as H3_STREAM_CREATION_ERROR.
    try std.testing.expectError(error.ConnectionError, stack.ingest(6, buf[0..total], false));
}

test "ingest: duplicate peer QPACK encoder stream rejected (RFC 9204 §4.2)" {
    const allocator = std.testing.allocator;
    var stack = Stack.init(allocator, true);
    defer stack.deinit();

    // QPACK encoder stream: just the type byte with no payload is enough
    // to claim the stream; processQpackEncoderStream returns need_more
    // when data is empty after the type byte.
    const encoder_type = [_]u8{0x02};

    _ = try stack.ingest(6, &encoder_type, false);
    try std.testing.expectEqual(@as(?u64, 6), stack.peer_qpack_encoder);

    try std.testing.expectError(error.ConnectionError, stack.ingest(10, &encoder_type, false));
}

test "ingest: duplicate peer QPACK decoder stream rejected (RFC 9204 §4.2)" {
    const allocator = std.testing.allocator;
    var stack = Stack.init(allocator, true);
    defer stack.deinit();

    const decoder_type = [_]u8{0x03};

    _ = try stack.ingest(10, &decoder_type, false);
    try std.testing.expectEqual(@as(?u64, 10), stack.peer_qpack_decoder);

    try std.testing.expectError(error.ConnectionError, stack.ingest(14, &decoder_type, false));
}

test "control stream: first frame must be SETTINGS (RFC 9114 §6.2.1)" {
    const allocator = std.testing.allocator;
    var stack = Stack.init(allocator, true);
    defer stack.deinit();

    // Build: [type=0x00] [GOAWAY frame] — no SETTINGS first.
    var buf: [64]u8 = undefined;
    buf[0] = 0x00;
    const goaway_len = try frame.writeGoawayFrame(buf[1..], 0);
    const total = 1 + goaway_len;

    try std.testing.expectError(error.ConnectionError, stack.ingest(2, buf[0..total], false));
}

test "control stream: repeated SETTINGS rejected (RFC 9114 §7.2.4)" {
    const allocator = std.testing.allocator;
    var stack = Stack.init(allocator, true);
    defer stack.deinit();

    // Build: [type=0x00] [SETTINGS] [SETTINGS] — two SETTINGS frames.
    var buf: [512]u8 = undefined;
    buf[0] = 0x00;
    const params = [_]frame.SettingsParam{
        .{ .id = @intFromEnum(frame.SettingsId.qpack_max_table_capacity), .value = 0 },
    };
    const s1 = try frame.writeSettingsFrame(buf[1..], &params);
    const s2 = try frame.writeSettingsFrame(buf[1 + s1 ..], &params);
    const total = 1 + s1 + s2;

    try std.testing.expectError(error.ConnectionError, stack.ingest(2, buf[0..total], false));
}

test "control stream: DATA frame rejected (RFC 9114 §7.2.1)" {
    const allocator = std.testing.allocator;
    var stack = Stack.init(allocator, true);
    defer stack.deinit();

    // Build: [type=0x00] [SETTINGS] [DATA] — DATA is forbidden on control.
    var buf: [512]u8 = undefined;
    const prologue_len = try encodeControlStreamPrologue(&buf);
    const data_len = try frame.writeDataFrame(buf[prologue_len..], "payload");
    const total = prologue_len + data_len;

    try std.testing.expectError(error.ConnectionError, stack.ingest(2, buf[0..total], false));
}

test "control stream: GOAWAY after SETTINGS accepted (RFC 9114 §7.2.6)" {
    const allocator = std.testing.allocator;
    var stack = Stack.init(allocator, true);
    defer stack.deinit();

    // Build: [type=0x00] [SETTINGS] [GOAWAY] — valid control-stream sequence.
    var buf: [512]u8 = undefined;
    const prologue_len = try encodeControlStreamPrologue(&buf);
    const goaway_len = try frame.writeGoawayFrame(buf[prologue_len..], 8);
    const total = prologue_len + goaway_len;

    const result = try stack.ingest(2, buf[0..total], false);
    // Expect both a SETTINGS event and a GOAWAY event.
    var saw_settings = false;
    var saw_goaway = false;
    for (result.events) |ev| {
        switch (ev) {
            .settings => saw_settings = true,
            .goaway => |g| {
                saw_goaway = true;
                try std.testing.expectEqual(@as(u64, 8), g.stream_id);
            },
            else => {},
        }
    }
    try std.testing.expect(saw_settings);
    try std.testing.expect(saw_goaway);
}

test "control stream: re-delivered buffer does not re-parse type byte or SETTINGS" {
    const allocator = std.testing.allocator;
    var stack = Stack.init(allocator, true);
    defer stack.deinit();

    // The QUIC handler does not consumeRead uni streams, so it re-delivers the
    // whole stream buffer (type byte + all frames so far) on each STREAM
    // frame. Frame 1: [type][SETTINGS]. Frame 2 (re-delivers frame 1's bytes
    // plus): [type][SETTINGS][GOAWAY]. The second ingest must NOT re-parse the
    // type byte (as a DATA frame) or the SETTINGS (which would be a repeated-
    // SETTINGS connection error); it must parse only the new GOAWAY.
    var buf: [512]u8 = undefined;
    const prologue_len = try encodeControlStreamPrologue(&buf);

    const r1 = try stack.ingest(2, buf[0..prologue_len], false);
    var saw_settings = false;
    for (r1.events) |ev| if (ev == .settings) {
        saw_settings = true;
    };
    try std.testing.expect(saw_settings);

    const goaway_len = try frame.writeGoawayFrame(buf[prologue_len..], 8);
    const total = prologue_len + goaway_len;

    // Re-deliver the full buffer (frame 1 bytes + GOAWAY), as the handler does.
    const r2 = try stack.ingest(2, buf[0..total], false);
    var saw_goaway = false;
    for (r2.events) |ev| switch (ev) {
        .goaway => |g| {
            saw_goaway = true;
            try std.testing.expectEqual(@as(u64, 8), g.stream_id);
        },
        else => {},
    };
    try std.testing.expect(saw_goaway);
}

test "qpack encoder stream: Insert rejected under zero capacity (RFC 9204 §4.3)" {
    const allocator = std.testing.allocator;
    var stack = Stack.init(allocator, true);
    defer stack.deinit();

    // Build a valid Insert With Literal Name instruction using an
    // untethered Encoder (the Stack's decoder must reject it).
    var encoder = qpack.Encoder.init(4096);
    var payload: [256]u8 = undefined;
    const enc_len = try encoder.buildInsertLiteral(&payload, "x-custom", "value");

    // Claim the peer QPACK encoder stream (client uni id 6) with
    // the type byte, followed immediately by the Insert instruction.
    var buf: [260]u8 = undefined;
    buf[0] = 0x02; // UniStreamType.qpack_encoder
    @memcpy(buf[1 .. 1 + enc_len], payload[0..enc_len]);
    const total = 1 + enc_len;

    // The Stack advertises qpack_max_table_capacity = 0, so its
    // decoder is initialized with max_allowed_capacity = 0 and
    // processEncoderStream returns error.InvalidEncoding on any
    // Insert — which the Stack translates to error.QpackError.
    try std.testing.expectError(error.QpackError, stack.ingest(6, buf[0..total], false));
}

test "qpack encoder stream: Set Capacity 0 is an accepted no-op" {
    const allocator = std.testing.allocator;
    var stack = Stack.init(allocator, true);
    defer stack.deinit();

    // Build "Set Dynamic Table Capacity 0" — 001xxxxx with 5-bit
    // prefix value 0, which fits in the prefix → single byte 0x20.
    var buf: [4]u8 = undefined;
    buf[0] = 0x02; // UniStreamType.qpack_encoder
    buf[1] = 0x20; // Set Dynamic Table Capacity 0

    // Should succeed (no-op).
    _ = try stack.ingest(6, buf[0..2], false);
    try std.testing.expectEqual(@as(?u64, 6), stack.peer_qpack_encoder);
}

test "qpack encoder stream: Set Capacity > 0 rejected under zero advertised capacity" {
    const allocator = std.testing.allocator;
    var stack = Stack.init(allocator, true);
    defer stack.deinit();

    // Build "Set Dynamic Table Capacity 2048" via the Encoder helper.
    var encoder = qpack.Encoder.init(4096);
    var payload: [16]u8 = undefined;
    const enc_len = try encoder.buildSetCapacity(&payload, 2048);

    var buf: [32]u8 = undefined;
    buf[0] = 0x02; // UniStreamType.qpack_encoder
    @memcpy(buf[1 .. 1 + enc_len], payload[0..enc_len]);
    const total = 1 + enc_len;

    try std.testing.expectError(error.QpackError, stack.ingest(6, buf[0..total], false));
}

// Build a minimal h3 HEADERS frame for a request. Writes into `buf`
// and returns the bytes written. Generates static-table only pseudo
// headers so no dynamic table is required.
fn encodeRequestHeadersFrame(
    stack: *Stack,
    buf: []u8,
    method: []const u8,
    path: []const u8,
    scheme: []const u8,
    authority: []const u8,
) !usize {
    const headers_to_encode = [_]Header{
        .{ .name = ":method", .value = method },
        .{ .name = ":path", .value = path },
        .{ .name = ":scheme", .value = scheme },
        .{ .name = ":authority", .value = authority },
    };
    var qpack_buf: [1024]u8 = undefined;
    const qpack_len = try stack.qpack_encoder.encode(&qpack_buf, &headers_to_encode);
    return try frame.writeHeadersFrame(buf, qpack_buf[0..qpack_len]);
}

test "request stream: defer-until-FIN — partial ingest emits no events" {
    const allocator = std.testing.allocator;
    var stack = Stack.init(allocator, true);
    defer stack.deinit();

    var buf: [512]u8 = undefined;
    const len = try encodeRequestHeadersFrame(&stack, &buf, "GET", "/", "https", "example.com");

    // end_stream=false should buffer nothing and emit no events.
    const result = try stack.ingest(0, buf[0..len], false);
    try std.testing.expect(result.need_more);
    try std.testing.expectEqual(@as(usize, 0), result.events.len);
}

test "request stream: single-STREAM-frame GET dispatches RequestReadyEvent" {
    const allocator = std.testing.allocator;
    var stack = Stack.init(allocator, true);
    defer stack.deinit();

    var buf: [512]u8 = undefined;
    const len = try encodeRequestHeadersFrame(&stack, &buf, "GET", "/plaintext", "https", "example.com");

    const result = try stack.ingest(0, buf[0..len], true);
    try std.testing.expectEqual(@as(usize, 1), result.events.len);
    const ev = result.events[0];
    try std.testing.expect(ev == .request_ready);
    const req = ev.request_ready;
    try std.testing.expectEqual(@as(u64, 0), req.stream_id);
    try std.testing.expectEqual(@as(usize, 0), req.body.len);

    // Verify pseudo-headers made it through QPACK round-trip.
    var saw_method = false;
    var saw_path = false;
    for (req.headers) |h| {
        if (std.mem.eql(u8, h.name, ":method")) {
            saw_method = true;
            try std.testing.expectEqualStrings("GET", h.value);
        } else if (std.mem.eql(u8, h.name, ":path")) {
            saw_path = true;
            try std.testing.expectEqualStrings("/plaintext", h.value);
        }
    }
    try std.testing.expect(saw_method);
    try std.testing.expect(saw_path);
}

test "request stream: single DATA frame body survives input buffer reuse" {
    const allocator = std.testing.allocator;
    var stack = Stack.init(allocator, true);
    defer stack.deinit();

    var buf: [1024]u8 = undefined;
    const hdr_len = try encodeRequestHeadersFrame(&stack, &buf, "POST", "/echo", "https", "example.com");
    const body_payload = "hello world";
    const data_len = try frame.writeDataFrame(buf[hdr_len..], body_payload);
    const total = hdr_len + data_len;

    const result = try stack.ingest(0, buf[0..total], true);
    try std.testing.expectEqual(@as(usize, 1), result.events.len);
    const req = result.events[0].request_ready;
    try std.testing.expectEqualStrings(body_payload, req.body);

    // Lifetime invariant (regression for the dangling-body bug): the
    // emitted body must NOT alias the input buffer, since in production
    // that buffer (a handler-local decrypted STREAM frame) is reclaimed
    // before the event is dispatched. Clobbering `buf` must not corrupt
    // the body.
    const body_ptr_addr = @intFromPtr(req.body.ptr);
    const buf_start = @intFromPtr(&buf[0]);
    const buf_end = buf_start + buf.len;
    try std.testing.expect(body_ptr_addr < buf_start or body_ptr_addr >= buf_end);
    @memset(&buf, 0xAA);
    try std.testing.expectEqualStrings(body_payload, req.body);
}

test "request stream: multi-DATA-frame body concatenated" {
    const allocator = std.testing.allocator;
    var stack = Stack.init(allocator, true);
    defer stack.deinit();

    var buf: [1024]u8 = undefined;
    const hdr_len = try encodeRequestHeadersFrame(&stack, &buf, "POST", "/echo", "https", "example.com");
    const data1_len = try frame.writeDataFrame(buf[hdr_len..], "part1");
    const data2_len = try frame.writeDataFrame(buf[hdr_len + data1_len ..], "part2");
    const total = hdr_len + data1_len + data2_len;

    const result = try stack.ingest(0, buf[0..total], true);
    try std.testing.expect(!result.need_more);
    try std.testing.expect(result.events.len == 1);
    const evt = result.events[0].request_ready;
    try std.testing.expectEqualStrings("part1part2", evt.body);

    // Body must survive the input buffer being reused (regression for
    // the dangling-stack-slice bug).
    @memset(&buf, 0xAA);
    try std.testing.expectEqualStrings("part1part2", evt.body);
}

test "request stream: slow-path multi-ingest with 8KB POST body" {
    const allocator = std.testing.allocator;
    var stack = Stack.init(allocator, true);
    defer stack.deinit();

    // Build a complete H3 request: HEADERS + DATA(8KB body)
    var buf: [16384]u8 = undefined;
    const hdr_len = try encodeRequestHeadersFrame(&stack, &buf, "POST", "/echo", "https", "example.com");
    const body = [_]u8{'x'} ** 8192;
    const data_len = try frame.writeDataFrame(buf[hdr_len..], &body);
    const total = hdr_len + data_len;

    // Simulate the slow path: multiple ingest calls with end_stream=false
    // (mimicking the handler feeding recv_buffer contents on each packet),
    // then one final call with end_stream=true.
    const chunk_size: usize = 1200;
    var offset: usize = chunk_size;
    while (offset < total) : (offset += chunk_size) {
        const partial = @min(offset, total);
        const result = try stack.ingest(4, buf[0..partial], false);
        try std.testing.expect(result.need_more);
        try std.testing.expectEqual(@as(usize, 0), result.events.len);
    }

    // Final call with all data and end_stream=true
    const result = try stack.ingest(4, buf[0..total], true);
    try std.testing.expect(!result.need_more);
    try std.testing.expectEqual(@as(usize, 1), result.events.len);
    const req = result.events[0].request_ready;
    try std.testing.expectEqual(@as(u64, 4), req.stream_id);
    try std.testing.expectEqual(@as(usize, 8192), req.body.len);
    try std.testing.expectEqualStrings(&body, req.body);
}

test "request stream: DATA before HEADERS is H3_FRAME_UNEXPECTED" {
    const allocator = std.testing.allocator;
    var stack = Stack.init(allocator, true);
    defer stack.deinit();

    var buf: [64]u8 = undefined;
    const data_len = try frame.writeDataFrame(&buf, "orphan body");
    // A DATA frame with no preceding HEADERS is a connection error; the stack
    // records the H3 code for the QUIC layer to close with.
    try std.testing.expectError(error.ConnectionError, stack.ingest(0, buf[0..data_len], true));
    try std.testing.expectEqual(@as(?u64, H3_FRAME_UNEXPECTED), stack.conn_error_code);
}

test "request stream: empty stream with FIN and no frames is malformed" {
    const allocator = std.testing.allocator;
    var stack = Stack.init(allocator, true);
    defer stack.deinit();

    const empty: []const u8 = &.{};
    try std.testing.expectError(error.InvalidFrame, stack.ingest(0, empty, true));
}

test "request stream: zero per-request heap alloc after warmup" {
    // Drive the Stack through many requests using a counting allocator
    // and assert that the steady-state request path doesn't call alloc.
    // The first request is allowed to grow the events ArrayList;
    // subsequent requests must reuse capacity via
    // clearRetainingCapacity (called by the handler between packets
    // in production; we mimic that here).
    var counting = CountingAllocator.init(std.testing.allocator);
    const allocator = counting.allocator();

    var stack = Stack.init(allocator, true);
    defer stack.deinit();

    var buf: [512]u8 = undefined;
    const len = try encodeRequestHeadersFrame(&stack, &buf, "GET", "/plaintext", "https", "example.com");

    // Warmup: first ingest grows events ArrayList. Allowed.
    _ = try stack.ingest(0, buf[0..len], true);
    stack.events.clearRetainingCapacity();
    stack.resetPerPacketScratch();

    const alloc_count_before = counting.alloc_count;

    // Steady state: 1000 requests must not add a single heap alloc.
    // Mimic the handler's per-packet reset: clear events and scratch
    // between requests, just like `Handler.processPacket` does via
    // `clearEvents` in production.
    var stream_id: u64 = 4;
    var i: usize = 0;
    while (i < 1000) : (i += 1) {
        _ = try stack.ingest(stream_id, buf[0..len], true);
        stack.events.clearRetainingCapacity();
        stack.resetPerPacketScratch();
        stream_id += 4;
    }

    const alloc_count_after = counting.alloc_count;
    try std.testing.expectEqual(alloc_count_before, alloc_count_after);
}

/// Minimal allocator wrapper that counts allocations. Used by the
/// zero-alloc regression test above to lock in the invariant.
const CountingAllocator = struct {
    parent: std.mem.Allocator,
    alloc_count: usize = 0,

    fn init(parent: std.mem.Allocator) CountingAllocator {
        return .{ .parent = parent };
    }

    fn allocator(self: *CountingAllocator) std.mem.Allocator {
        return .{
            .ptr = self,
            .vtable = &.{
                .alloc = alloc,
                .resize = resize,
                .remap = remap,
                .free = free,
            },
        };
    }

    fn alloc(ctx: *anyopaque, len: usize, alignment: std.mem.Alignment, ret_addr: usize) ?[*]u8 {
        const self: *CountingAllocator = @ptrCast(@alignCast(ctx));
        self.alloc_count += 1;
        return self.parent.rawAlloc(len, alignment, ret_addr);
    }

    fn resize(ctx: *anyopaque, buf: []u8, alignment: std.mem.Alignment, new_len: usize, ret_addr: usize) bool {
        const self: *CountingAllocator = @ptrCast(@alignCast(ctx));
        return self.parent.rawResize(buf, alignment, new_len, ret_addr);
    }

    fn remap(ctx: *anyopaque, buf: []u8, alignment: std.mem.Alignment, new_len: usize, ret_addr: usize) ?[*]u8 {
        const self: *CountingAllocator = @ptrCast(@alignCast(ctx));
        return self.parent.rawRemap(buf, alignment, new_len, ret_addr);
    }

    fn free(ctx: *anyopaque, buf: []u8, alignment: std.mem.Alignment, ret_addr: usize) void {
        const self: *CountingAllocator = @ptrCast(@alignCast(ctx));
        self.parent.rawFree(buf, alignment, ret_addr);
    }
};

test "response body chunking - small body" {
    const allocator = std.testing.allocator;
    var stack = Stack.init(allocator, true);
    defer stack.deinit();

    var buf: [4096]u8 = undefined;
    const headers = [_]Header{
        .{ .name = "content-type", .value = "text/plain" },
    };

    // Small body should produce single DATA frame
    const small_body = "Hello, World!";
    const len = try stack.encodeResponse(&buf, 200, &headers, small_body);
    try std.testing.expect(len > 0);

    // Parse and verify we get HEADERS + DATA
    var offset: usize = 0;

    // Parse HEADERS frame
    const headers_result = try frame.parseFrame(buf[offset..len], allocator);
    try std.testing.expect(headers_result.frame == .headers);
    offset += headers_result.consumed;

    // Parse single DATA frame
    const data_result = try frame.parseFrame(buf[offset..len], allocator);
    try std.testing.expect(data_result.frame == .data);
    try std.testing.expectEqualStrings(small_body, data_result.frame.data.data);
}

test "response body chunking - large body" {
    const allocator = std.testing.allocator;
    var stack = Stack.init(allocator, true);
    defer stack.deinit();

    // Create body larger than MAX_DATA_FRAME_SIZE
    var large_body: [MAX_DATA_FRAME_SIZE + 1000]u8 = undefined;
    for (&large_body, 0..) |*c, i| {
        c.* = @truncate(i % 256);
    }

    var buf: [65536]u8 = undefined;
    const headers = [_]Header{
        .{ .name = "content-type", .value = "application/octet-stream" },
    };

    const len = try stack.encodeResponse(&buf, 200, &headers, &large_body);
    try std.testing.expect(len > 0);

    // Parse and verify we get HEADERS + 2 DATA frames
    var offset: usize = 0;

    // Parse HEADERS frame
    const headers_result = try frame.parseFrame(buf[offset..len], allocator);
    try std.testing.expect(headers_result.frame == .headers);
    offset += headers_result.consumed;

    // Parse first DATA frame (should be MAX_DATA_FRAME_SIZE)
    const data1_result = try frame.parseFrame(buf[offset..len], allocator);
    try std.testing.expect(data1_result.frame == .data);
    try std.testing.expectEqual(MAX_DATA_FRAME_SIZE, data1_result.frame.data.data.len);
    offset += data1_result.consumed;

    // Parse second DATA frame (should be 1000 bytes)
    const data2_result = try frame.parseFrame(buf[offset..len], allocator);
    try std.testing.expect(data2_result.frame == .data);
    try std.testing.expectEqual(@as(usize, 1000), data2_result.frame.data.data.len);
}

test "response encoder streaming" {
    const allocator = std.testing.allocator;
    var stack = Stack.init(allocator, true);
    defer stack.deinit();

    // Create body larger than MAX_DATA_FRAME_SIZE
    var large_body: [MAX_DATA_FRAME_SIZE * 2 + 500]u8 = undefined;
    for (&large_body, 0..) |*c, i| {
        c.* = @truncate(i % 256);
    }

    const headers = [_]Header{
        .{ .name = "content-type", .value = "application/octet-stream" },
    };

    var encoder = Stack.ResponseEncoder.init(&stack, 200, &headers, &large_body);

    // Should not be done initially
    try std.testing.expect(!encoder.isDone());
    try std.testing.expectEqual(large_body.len, encoder.remainingBytes());

    var buf: [32768]u8 = undefined;
    var total_written: usize = 0;
    var chunks: usize = 0;

    // Encode chunks until done
    while (!encoder.isDone()) {
        const written = try encoder.next(&buf);
        total_written += written;
        chunks += 1;
    }

    // Should have produced 3 body chunks (plus headers in first call)
    try std.testing.expectEqual(@as(usize, 3), chunks);
    try std.testing.expect(encoder.isDone());
    try std.testing.expectEqual(@as(usize, 0), encoder.remainingBytes());
}

test "validateRequestHeaders: well-formed request is accepted" {
    const h = [_]Header{
        .{ .name = ":method", .value = "GET" },
        .{ .name = ":scheme", .value = "https" },
        .{ .name = ":path", .value = "/" },
        .{ .name = ":authority", .value = "example.com" },
        .{ .name = "user-agent", .value = "h3spec" },
    };
    try std.testing.expect(Stack.validateRequestHeaders(&h) == null);
}

test "validateRequestHeaders: duplicate pseudo-header is H3_MESSAGE_ERROR" {
    const h = [_]Header{
        .{ .name = ":method", .value = "GET" },
        .{ .name = ":scheme", .value = "https" },
        .{ .name = ":path", .value = "/" },
        .{ .name = ":path", .value = "/other" },
    };
    try std.testing.expectEqual(@as(?u64, H3_MESSAGE_ERROR), Stack.validateRequestHeaders(&h));
}

test "validateRequestHeaders: missing mandatory pseudo-header is H3_MESSAGE_ERROR" {
    const h = [_]Header{
        .{ .name = ":scheme", .value = "https" },
        .{ .name = ":path", .value = "/" },
    };
    try std.testing.expectEqual(@as(?u64, H3_MESSAGE_ERROR), Stack.validateRequestHeaders(&h));
}

test "validateRequestHeaders: pseudo-header after a regular field is H3_MESSAGE_ERROR" {
    const h = [_]Header{
        .{ .name = ":method", .value = "GET" },
        .{ .name = ":scheme", .value = "https" },
        .{ .name = "accept", .value = "*/*" },
        .{ .name = ":path", .value = "/" },
    };
    try std.testing.expectEqual(@as(?u64, H3_MESSAGE_ERROR), Stack.validateRequestHeaders(&h));
}

test "validateRequestHeaders: prohibited pseudo-header is H3_MESSAGE_ERROR" {
    const h = [_]Header{
        .{ .name = ":method", .value = "GET" },
        .{ .name = ":scheme", .value = "https" },
        .{ .name = ":path", .value = "/" },
        .{ .name = ":status", .value = "200" },
    };
    try std.testing.expectEqual(@as(?u64, H3_MESSAGE_ERROR), Stack.validateRequestHeaders(&h));
}

test "validateRequestHeaders: uppercase field name is H3_MESSAGE_ERROR" {
    const h = [_]Header{
        .{ .name = ":method", .value = "GET" },
        .{ .name = ":scheme", .value = "https" },
        .{ .name = ":path", .value = "/" },
        .{ .name = "X-Custom", .value = "1" },
    };
    try std.testing.expectEqual(@as(?u64, H3_MESSAGE_ERROR), Stack.validateRequestHeaders(&h));
}

test "validateRequestHeaders: connection-specific fields are H3_MESSAGE_ERROR" {
    inline for (.{ "connection", "keep-alive", "proxy-connection", "transfer-encoding", "upgrade" }) |bad| {
        const h = [_]Header{
            .{ .name = ":method", .value = "GET" },
            .{ .name = ":scheme", .value = "https" },
            .{ .name = ":path", .value = "/" },
            .{ .name = bad, .value = "x" },
        };
        try std.testing.expectEqual(@as(?u64, H3_MESSAGE_ERROR), Stack.validateRequestHeaders(&h));
    }
}

test "validateRequestHeaders: te may only be trailers" {
    const bad = [_]Header{
        .{ .name = ":method", .value = "GET" },
        .{ .name = ":scheme", .value = "https" },
        .{ .name = ":path", .value = "/" },
        .{ .name = "te", .value = "gzip" },
    };
    try std.testing.expectEqual(@as(?u64, H3_MESSAGE_ERROR), Stack.validateRequestHeaders(&bad));
    const ok = [_]Header{
        .{ .name = ":method", .value = "GET" },
        .{ .name = ":scheme", .value = "https" },
        .{ .name = ":path", .value = "/" },
        .{ .name = "te", .value = "trailers" },
    };
    try std.testing.expect(Stack.validateRequestHeaders(&ok) == null);
}

test "validateRequestHeaders: CONNECT omits scheme and path" {
    const h = [_]Header{
        .{ .name = ":method", .value = "CONNECT" },
        .{ .name = ":authority", .value = "example.com:443" },
    };
    try std.testing.expect(Stack.validateRequestHeaders(&h) == null);
}

test "validateSettings: valid HTTP/3 parameters are accepted" {
    const params = [_]frame.SettingsParam{
        .{ .id = 0x01, .value = 0 },
        .{ .id = 0x06, .value = 16384 },
        .{ .id = 0x07, .value = 0 },
    };
    try std.testing.expect(Stack.validateSettings(&params) == null);
}

test "validateSettings: HTTP/2-only setting id is H3_SETTINGS_ERROR" {
    inline for (.{ 0x02, 0x03, 0x04, 0x05 }) |bad| {
        const params = [_]frame.SettingsParam{.{ .id = bad, .value = 1 }};
        try std.testing.expectEqual(@as(?u64, H3_SETTINGS_ERROR), Stack.validateSettings(&params));
    }
}

test "validateSettings: duplicate setting id is H3_SETTINGS_ERROR" {
    const params = [_]frame.SettingsParam{
        .{ .id = 0x06, .value = 16384 },
        .{ .id = 0x06, .value = 8192 },
    };
    try std.testing.expectEqual(@as(?u64, H3_SETTINGS_ERROR), Stack.validateSettings(&params));
}

test "control stream: a non-SETTINGS first frame is H3_MISSING_SETTINGS" {
    const allocator = std.testing.allocator;
    var stack = Stack.init(allocator, true);
    defer stack.deinit();

    var buf: [64]u8 = undefined;
    buf[0] = 0x00; // UniStreamType.control
    const glen = try frame.writeGoawayFrame(buf[1..], 0);
    try std.testing.expectError(error.ConnectionError, stack.ingest(2, buf[0 .. 1 + glen], false));
    try std.testing.expectEqual(@as(?u64, H3_MISSING_SETTINGS), stack.conn_error_code);
}

test "control stream: a second SETTINGS frame is H3_FRAME_UNEXPECTED" {
    const allocator = std.testing.allocator;
    var stack = Stack.init(allocator, true);
    defer stack.deinit();

    var buf: [128]u8 = undefined;
    buf[0] = 0x00;
    const params = [_]frame.SettingsParam{.{ .id = 0x01, .value = 0 }};
    const s1 = try frame.writeSettingsFrame(buf[1..], &params);
    const s2 = try frame.writeSettingsFrame(buf[1 + s1 ..], &params);
    try std.testing.expectError(error.ConnectionError, stack.ingest(2, buf[0 .. 1 + s1 + s2], false));
    try std.testing.expectEqual(@as(?u64, H3_FRAME_UNEXPECTED), stack.conn_error_code);
}

test "control stream: a DATA frame is H3_FRAME_UNEXPECTED" {
    const allocator = std.testing.allocator;
    var stack = Stack.init(allocator, true);
    defer stack.deinit();

    var buf: [128]u8 = undefined;
    const plen = try encodeControlStreamPrologue(&buf);
    const dlen = try frame.writeDataFrame(buf[plen..], "x");
    try std.testing.expectError(error.ConnectionError, stack.ingest(2, buf[0 .. plen + dlen], false));
    try std.testing.expectEqual(@as(?u64, H3_FRAME_UNEXPECTED), stack.conn_error_code);
}

test "control stream: an HTTP/2 setting id is H3_SETTINGS_ERROR" {
    const allocator = std.testing.allocator;
    var stack = Stack.init(allocator, true);
    defer stack.deinit();

    var buf: [64]u8 = undefined;
    buf[0] = 0x00;
    const params = [_]frame.SettingsParam{.{ .id = 0x03, .value = 100 }};
    const slen = try frame.writeSettingsFrame(buf[1..], &params);
    try std.testing.expectError(error.ConnectionError, stack.ingest(2, buf[0 .. 1 + slen], false));
    try std.testing.expectEqual(@as(?u64, H3_SETTINGS_ERROR), stack.conn_error_code);
}

test "control stream: an increasing GOAWAY id is H3_ID_ERROR" {
    const allocator = std.testing.allocator;
    var stack = Stack.init(allocator, true);
    defer stack.deinit();

    var buf: [128]u8 = undefined;
    const plen = try encodeControlStreamPrologue(&buf);
    const g1 = try frame.writeGoawayFrame(buf[plen..], 4);
    const g2 = try frame.writeGoawayFrame(buf[plen + g1 ..], 8);
    try std.testing.expectError(error.ConnectionError, stack.ingest(2, buf[0 .. plen + g1 + g2], false));
    try std.testing.expectEqual(@as(?u64, H3_ID_ERROR), stack.conn_error_code);
}

test "uni stream: a second control stream is H3_STREAM_CREATION_ERROR" {
    const allocator = std.testing.allocator;
    var stack = Stack.init(allocator, true);
    defer stack.deinit();

    var buf: [256]u8 = undefined;
    const total = try encodeControlStreamPrologue(&buf);
    _ = try stack.ingest(2, buf[0..total], false);
    try std.testing.expectError(error.ConnectionError, stack.ingest(6, buf[0..total], false));
    try std.testing.expectEqual(@as(?u64, H3_STREAM_CREATION_ERROR), stack.conn_error_code);
}

test "uni stream: a client-opened push stream is H3_STREAM_CREATION_ERROR" {
    const allocator = std.testing.allocator;
    var stack = Stack.init(allocator, true);
    defer stack.deinit();

    // Uni stream whose first byte is the push stream type (0x01).
    const data = [_]u8{ 0x01, 0x00 };
    try std.testing.expectError(error.ConnectionError, stack.ingest(2, &data, false));
    try std.testing.expectEqual(@as(?u64, H3_STREAM_CREATION_ERROR), stack.conn_error_code);
}

test "uni stream: closing the control stream is H3_CLOSED_CRITICAL_STREAM" {
    const allocator = std.testing.allocator;
    var stack = Stack.init(allocator, true);
    defer stack.deinit();

    var buf: [256]u8 = undefined;
    const total = try encodeControlStreamPrologue(&buf);
    // Open the control stream (no FIN): accepted.
    _ = try stack.ingest(2, buf[0..total], false);
    try std.testing.expect(stack.conn_error_code == null);
    // A later empty frame with FIN closes the critical stream.
    const empty: []const u8 = &.{};
    try std.testing.expectError(error.ConnectionError, stack.ingest(2, empty, true));
    try std.testing.expectEqual(@as(?u64, H3_CLOSED_CRITICAL_STREAM), stack.conn_error_code);
}

test "uni stream: a control stream closed on its first frame is H3_CLOSED_CRITICAL_STREAM" {
    const allocator = std.testing.allocator;
    var stack = Stack.init(allocator, true);
    defer stack.deinit();

    var buf: [256]u8 = undefined;
    const total = try encodeControlStreamPrologue(&buf);
    // SETTINGS plus FIN on the very first frame of the control stream.
    try std.testing.expectError(error.ConnectionError, stack.ingest(2, buf[0..total], true));
    try std.testing.expectEqual(@as(?u64, H3_CLOSED_CRITICAL_STREAM), stack.conn_error_code);
}

test "qpack request headers: a bad static index is QPACK_DECOMPRESSION_FAILED" {
    const allocator = std.testing.allocator;
    var stack = Stack.init(allocator, true);
    defer stack.deinit();

    // HEADERS frame (type 0x01, len 4) whose QPACK field section is
    // [RIC=0][Base=0][Indexed Field Line, static, index 100] — index 100 is
    // past the static table, so decode fails.
    const h = [_]u8{ 0x01, 0x04, 0x00, 0x00, 0xff, 0x25 };
    try std.testing.expectError(error.QpackError, stack.ingest(0, &h, true));
    try std.testing.expectEqual(@as(?u64, QPACK_DECOMPRESSION_FAILED), stack.conn_error_code);
}

test "qpack encoder stream: capacity above the advertised limit is QPACK_ENCODER_STREAM_ERROR" {
    const allocator = std.testing.allocator;
    var stack = Stack.init(allocator, true);
    defer stack.deinit();

    var enc = qpack.Encoder.init(4096);
    var instr: [8]u8 = undefined;
    const ilen = try enc.buildSetCapacity(&instr, 100); // stack advertised capacity 0
    var buf: [16]u8 = undefined;
    buf[0] = 0x02; // UniStreamType.qpack_encoder
    @memcpy(buf[1 .. 1 + ilen], instr[0..ilen]);
    try std.testing.expectError(error.QpackError, stack.ingest(10, buf[0 .. 1 + ilen], false));
    try std.testing.expectEqual(@as(?u64, QPACK_ENCODER_STREAM_ERROR), stack.conn_error_code);
}

test "qpack decoder stream: Insert Count Increment of 0 is QPACK_DECODER_STREAM_ERROR" {
    const allocator = std.testing.allocator;
    var stack = Stack.init(allocator, true);
    defer stack.deinit();

    // UniStreamType.qpack_decoder (0x03) then an Insert Count Increment of 0 (0x00).
    const data = [_]u8{ 0x03, 0x00 };
    try std.testing.expectError(error.QpackError, stack.ingest(14, &data, false));
    try std.testing.expectEqual(@as(?u64, QPACK_DECODER_STREAM_ERROR), stack.conn_error_code);
}
