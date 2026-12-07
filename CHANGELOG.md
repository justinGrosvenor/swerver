# Changelog

## Unreleased

## 0.1.0-alpha.36 — 2026-12-07

### HTTP/3 conformance

- swerver now serializes a QUIC or HTTP/3 CONNECTION_CLOSE when a peer violates
  the protocol, instead of staying silent. Previously no CONNECTION_CLOSE frame
  was ever put on the wire, so malformed QUIC, TLS, HTTP/3, and QPACK input was
  dropped without telling the peer why.
- QUIC transport: close with the correct transport error code on invalid client
  transport parameters, malformed or illegal frames, reserved header bits,
  frames that are forbidden in Initial or Handshake packets, CRYPTO buffer
  overflow, and stream-state violations (RFC 9000).
- TLS: a fatal handshake alert (no common ALPN, an absent
  quic_transport_parameters extension, an unexpected handshake message) now
  closes the connection with the matching CRYPTO_ERROR code (RFC 9001).
- HTTP/3: reject a malformed request (bad pseudo-headers, an uppercase field
  name, a connection-specific field) with H3_MESSAGE_ERROR, a DATA frame before
  HEADERS with H3_FRAME_UNEXPECTED, and control-stream, SETTINGS,
  stream-creation, and closed-critical-stream violations with their RFC 9114
  error codes.
- QPACK: a field section that cannot be decoded, or an invalid encoder-stream or
  decoder-stream instruction, now closes with the matching RFC 9204 error code.

## 0.1.0-alpha.35 — 2026-11-19

### Gateway security

- HTTP/2 and HTTP/3 proxy routes now enforce authentication, rate limits, and
  request body schemas before forwarding. Deployments that rely on swerver for
  access control should upgrade. Paid proxy routes require HTTP/1.1 and return
  501 on HTTP/2 and HTTP/3.
- Authenticated, paid, WASM-filtered, and tenant routes bypass the shared
  response cache. Requests carrying Authorization or Cookie also bypass it.
  This prevents one API-key consumer from receiving another consumer's response.
- WebSocket handshakes apply the route's forwarding rules and verified identity
  headers. Upgrades on paid or WASM-filtered routes return 501.
- HTTP/2 rejects fragmented requests that exceed its body buffering capacity
  before a handler can receive a truncated body.

Rebuild gateway deployments with their existing feature flags and restart them
with the updated binary. Synchronous upstream I/O can still delay unrelated
requests on the same worker when a backend is slow.

## 0.1.0-alpha.33 — 2026-09-23

- Add native handler suspension with monotonic timers, explicit completion tokens,
  typed value stashes, cancellation cleanup, and chained continuations. HTTP/1.1
  preserves pipeline order; HTTP/2 and HTTP/3 suspend individual streams.
- Keep native waits in a lazy, bounded per-worker registry sized by
  `max_connections`, independent of PostgreSQL, WASM, and FFI park capacity.
  Deferred responses retain middleware metadata and use normal finalization.
- Add an async handler example and live HTTP/1.1 and HTTP/2 regression checks.

## 0.1.0-alpha.32 — 2026-09-06

### FFI embedding

- **feat: embed swerver through libswerver (C ABI 5).** Run the server on a
  background thread, register host routes, and receive requests through a
  polling ring or coalesced socket wakeups. Request and response headers,
  in-place response bodies, and graceful draining are supported. Linux
  embedding selects epoll with cross-thread wake support. Build the shared
  library with `zig build lib -Doptimize=ReleaseFast`; hosts must target ABI 5.
- **fix: FFI response storage survives through delivery.** Response capacity
  reserves the server's header space, and malformed packed response headers
  close the connection cleanly.

### Authentication, FFI, and proxy caching

- **fix: JWT parsing keeps decoded claims in caller-owned storage.** Payloads
  are parsed once and remain alive through validation and header injection.
  The public Zig helper is now `auth.extractClaim(json, key, scratch)`: pass
  a writable parsing buffer (8 KiB matches the built-in validator). The returned
  string borrows the JSON or scratch until either is modified or released.
- **fix: concurrent FFI responses no longer overwrite completion entries.**
  Queue publication uses a short producer lock; body copies remain independent.
  Request IDs are claimed atomically so delayed duplicate responses cannot
  claim a recycled slot. These concurrency fixes preserve C ABI 5.
- **fix: shared cache directives and response variation are enforced.**
  Cache-Control directive names are case-insensitive, quoted values are parsed,
  and responses with unsupported Vary fields bypass storage. Configured Vary
  keys distinguish missing, empty, and repeated request fields.
- **feat: WASM host calls support 1,024 parked requests, up from 64.** Token
  indices use 10 bits, with a 22-bit generation counter. Large control test
  fixtures use heap storage, and overflow/recovery tests use unique connection
  IDs beyond the capacity boundary.
- **fix: Unix upstream connections skip TCP_NODELAY.** Unix domain sockets
  no longer fail setup because of a TCP-only socket option.

### HTTP/2 / gRPC

- **fix: TLS H2 resumes plaintext buffered behind write backpressure.** When
  the H2 parser paused with its write queue near capacity, the TLS drain loop
  flushed the responses but asked OpenSSL for another record before returning
  to plaintext already in the connection buffer. A `WANT_READ` then stranded
  body-bearing multiplexed requests on edge-triggered backends. Buffered H2
  work is now resumed first, with partial-frame and socket-backpressure guards.

### Validation

- All feature test-matrix steps pass, with additional WASM, WASM + HTTP/2,
  and WASM + HTTP/3 coverage. Live HTTP tests cover cache policy and variation.
- The `swerver-benchmarks/js-compare` FFI suite completed 24 measured runs
  (three per version per scenario, 15 seconds each, 64 connections) without
  reported socket or HTTP errors. Compared with commit `0551f21`, median
  throughput changed by -0.41% (pipeline), -1.32% (baseline), +1.27% (JSON),
  and +1.73% (static) on an Apple M4 Max. These differences were within the
  observed run variation; the isolated loop's 14% cost did not appear in
  the HTTP benchmark.

## Previously released changes

### WASM / Tier-2

- **perf: broker control calls can use parallel socket lanes.** The new
  `wasm_control_connections` setting opens up to 16 independent connections for
  supervisor-style brokers, removing the single-socket FIFO from concurrent
  tenant cold starts. The default remains one for direct Nether compatibility.

### Static files

- **fix: cached static and precompressed files now follow mounted disk changes.**
  Per-worker static cache entries are revalidated once per second, including
  `.br` and `.gz` siblings. Atomic replacements and deletions therefore become
  visible without disabling the cache. This also prevents a temporary invalid
  compressed variant observed by one worker from poisoning later TLS requests.

### Observability

- **feat: OTLP trace exporter now supports TLS and custom headers.** The
  exporter previously did a plaintext-only HTTP POST with no auth header, so
  it could only reach a co-located collector. It now wraps the socket in TLS
  for `https://` collector URLs (verifying the peer against the system trust
  store, with hostname check + SNI — mirroring the x402 facilitator client),
  and sends operator-configured request headers via a new `otel.headers`
  config field in the `OTEL_EXPORTER_OTLP_HEADERS` form
  (`key1=value1,key2=value2`, e.g. `Authorization=Bearer …`). This lets
  swerver export directly to an authenticated OTLP backend (Honeycomb,
  Grafana Cloud, Dash0, …) without a collector sidecar. An `https://` URL in
  a build without TLS sends nothing rather than downgrading to plaintext, and
  CR/LF in a configured header is dropped (injection guard).

### x402

- **fix: local signature verification now actually verifies x402 payments.**
  The `enable-x402-crypto` path previously hashed a synthetic payload shape
  with EIP-191 personal_sign and discarded the recovered signer, and was
  gated off for any envelope carrying `x402Version` — i.e. every real client
  — so it never ran on live traffic. It now reconstructs the real EIP-712
  EIP-3009 `TransferWithAuthorization` digest from the payment envelope and
  the route's configured token domain (`asset`, `network`→chainId,
  `extra_name`/`extra_version`), recovers the signer, and requires it to
  equal `authorization.from` with `authorization.to` equal to the merchant —
  rejecting forgeries before a facilitator round-trip. Verified against an
  ethers v6 golden vector (domain separator, struct hash, and digest match
  byte-for-byte). When the route lacks complete domain config, verification
  is skipped and the request defers to the facilitator (no false rejects).

---

## 0.1.0-alpha.9 — 2026-05-20

### HTTP/1.1 Correctness

- **fix: pipelined uploads broken** — body accumulation consumed trailing
  bytes belonging to the next pipelined request, and the dispatch loop
  returned after body completion without re-entering the read path.
  Together these bugs caused keep-alive connections with multiple POST
  requests (e.g. upload benchmarks sending 5 requests per connection) to
  process only the first request and then stall until timeout.
  `continueBodyAccumulation` now tracks actual bytes consumed via
  `bytes_received` delta instead of assuming the entire read buffer is
  body data, and the dispatch loop re-enters `handleRead` after body
  completion to process any buffered pipelined data.

---

## 0.1.0-alpha.8 — 2026-05-20

HTTP/2 correctness and performance release. Three architectural improvements
to the H2 data path, a critical header handling fix, and new protocol tests.

### HTTP/2 Performance

- **feat: send-side flow control** — `canSend()` / `consumeSendWindow()` on
  the H2 stack enforce RFC 7540 send window limits before emitting DATA
  frames. `handleWindowUpdate` emits a `.window_opened` event when a window
  transitions from exhausted to available, triggering deferred stream drains.
- **feat: per-stream fair scheduling** — large response bodies (>
  max_frame_size) emit one DATA frame then stash the remainder as a
  `PendingH2Response`. The unified `drainPendingH2Streams` pump round-robins
  across file and in-memory response slots, preventing head-of-line blocking
  under multiplexing.
- **perf: write coalescing** — `sendHttp2ControlFrame` appends control bytes
  to the last write-queue entry when space permits, eliminating a 64KB buffer
  acquisition for ~50 bytes of SETTINGS ACK / PING ACK.
- **perf: pre-encode /blob for H2** — the 8KB `/blob` endpoint is now in the
  H2 pre-encoded cache, skipping per-request HPACK encoding and buffer
  acquisition. `H2_PREENCODED_BUF_SIZE` raised from 512 to 9216.
- **perf: widen write queue** — `write_queue_capacity` raised from 32 to 64
  to reduce starvation under multiplexed streams.

### HTTP/2 Correctness

- **fix: stream-level error for oversized headers** — header block buffer
  overflow and `HeaderListTooLarge` now return `RST_STREAM(REFUSED_STREAM)`
  per stream instead of `GOAWAY` that killed the entire connection. New
  `ParseState.stream_err` variant lets the ingest loop continue processing
  subsequent frames.
- **fix: header buffer sizing** — `HeaderBlockBytes` (HPACK wire buffer),
  `HeaderScratchBytes` (HPACK string decode scratch), and
  `DefaultMaxHeaderListSize` (RFC decoded size limit) all raised from
  4–8KB to 16KB, accommodating 4KB+ header values that the benchmark
  harness sends.
- **fix: ErrorCode enum values** — `ErrorCode` is now `enum(u32)` with
  RFC 7540 wire values, including `refused_stream` (0x7) and
  `internal_error` (0x2). `@intFromEnum` produces correct RST_STREAM
  error codes on the wire.
- **fix: flow control in pre-encoded path** — `sendH2PreencodedBytes` now
  calls `consumeSendWindow` before closing the stream.

### Tests

- **test: 6 new H2 protocol tests** — 4KB header acceptance, 30 small
  headers, stream error isolation (oversized header doesn't kill other
  streams), send window tracking, `window_opened` event emission.

### Benchmarks (Docker Desktop, 50 VUs, 15s)

| Scenario | alpha.7 | alpha.8 | vs nginx |
|---|---|---|---|
| h2-many-headers | 10K (12.8% err) | 884K (0% err) | -14% throughput |
| h2-large-response | 46K req/s | 72K req/s | **+33%** |
| h2-throughput | 150K | 144K | +49% |
| h2-concurrent-streams | 128K | 128K | +33% |

---

## 0.1.0-alpha.7 — 2026-05-19

API gateway feature set, identity-aware proxy, 15 hot-path performance
optimizations, and critical H2 upload flow control fix. Zig 0.16.0 stable.

### API Gateway

- **feat: WebSocket proxy** — bidirectional tunnel relay with HTTP Upgrade
  negotiation. Proxies WebSocket connections through configured upstreams.
- **feat: SNI multi-certificate TLS** — serve different certificates per
  hostname. Up to `MAX_SNI_ENTRIES` certificates selected at handshake time
  based on the SNI extension.
- **feat: admin API** — runtime route and upstream management on a separate
  port (default 9180) with API key authentication. Add, remove, and inspect
  routes and upstreams without restart.
- **feat: mTLS client certificate verification** — `client_ca_path` and
  `client_cert_required` config fields. Client certificate DN forwarded to
  upstream via headers.
- **feat: traffic splitting** — canary and blue-green deployments via
  weighted `traffic_split` targets on proxy routes. Percentage-based routing
  to multiple upstreams.
- **feat: response caching** — LRU response cache for proxy routes with
  configurable `max_entries`. Cache-Control aware with TTL expiry.
- **feat: gRPC-aware proxy** — HTTP/2 gRPC status code mapping and metadata
  passthrough. Content-type detection for gRPC frames.
- **feat: response compression** — gzip and deflate compression for proxy
  responses via zlib. Accept-Encoding negotiation.
- **feat: traffic mirroring** — shadow traffic to a mirror upstream for
  testing. Fire-and-forget copy of requests without affecting the primary
  response path.
- **feat: Consul service discovery** — automatic upstream resolution from
  Consul's service catalog with health-aware filtering.
- **feat: DNS service discovery** — resolve upstream servers from DNS A
  records with periodic refresh. Configurable TTL and resolver.
- **feat: OpenTelemetry trace export** — W3C trace context propagation and
  span export. Configurable via `otel` config section.
- **feat: request body validation** — JSON Schema subset validation via
  `body_schema` on routes. Type, required fields, min/max constraints.
- **feat: SIGHUP hot reload for routes and upstreams** — reload the full
  route table and upstream config from the JSON config file on SIGHUP.
  Previously only timeouts and limits were reloadable.
- **feat: per-consumer rate limiting** — rate limit buckets keyed by
  consumer identity (from auth headers) in addition to client IP.

### Identity & Authentication

- **feat: identity-aware proxy** — pluggable auth chain with API key and
  JWT authentication. Header mutation injects verified identity into upstream
  requests. Forward-auth support delegates to an external auth service.
- **feat: body discard mode** — per-route opt-in to consume request bodies
  without buffering. Handler receives `.len()` but body content is
  unavailable. Eliminates memory pressure on upload-heavy endpoints.
- **security: fix use-after-free, header injection, and timing leaks in
  auth** — constant-time comparison for API keys, header value sanitization,
  and lifetime fixes in the auth middleware.

### Performance

- **perf: quick-line fast path** — extract method + path from the request
  line without full header parsing. On pre-encoded cache hit, skip the
  router, middleware, and response encoding entirely.
- **perf: shrink Connection struct by ~130KB** — lazy allocation of
  per-connection H2 state and pending body slots.
- **perf: cache nowMs per event-loop tick** — single `clock_gettime` per
  event batch instead of per-event.
- **perf: eliminate clock_gettime from pre-encoded cache hits** — response
  coalescing reuses the tick-cached timestamp.
- **perf: pin forked workers to CPU cores (Linux)** — `sched_setaffinity`
  after fork for cache-local processing.
- **perf: fast-path exact match for literal-only routes** — O(1) hash
  lookup before trie traversal for routes with no parameters.
- **perf: lazy arena acquire for HTTP/2 GET dispatch** — skip buffer pool
  acquisition for bodyless request methods.
- **perf: skip getpeername on accept** — defer `getpeername` until the peer
  IP is actually needed.
- **perf: HPACK length-switch** — replace linear static table scan with a
  switch on header name length.
- **perf: refresh date cache per tick** — `Date` header string updated once
  per event-loop tick, not per response.
- **perf: cached date in H2 HPACK encoder** — pass pre-formatted date
  string to avoid repeated formatting.
- **perf: inline write drain during H1 pipelining** — flush enqueued
  responses to the kernel mid-batch so the client can overlap its next send
  with our remaining processing.
- **perf: skip realtimeNanos when OTel not configured** — avoid the
  syscall on the hot path when tracing is disabled.

### HTTP/2

- **fix: upload flow control deadlock** — the H2 stack conflated send and
  receive flow control windows. Client `WINDOW_UPDATE` frames and
  `SETTINGS_INITIAL_WINDOW_SIZE` were applied to the server's receive
  window instead of the send window, inflating it so `WINDOW_UPDATE`
  emission thresholds were never reached. Uploads >1MB stalled as the
  client exhausted its send window waiting for updates that never came.
  Fixed by adding separate `conn_send_window` / `initial_peer_window`
  tracking for the send direction.
- **fix: read buffer compaction for H2** — DATA frames left unconsumed
  partial frames at high buffer offsets with no room for new data. Added
  H2-specific buffer compaction that slides partial data to offset 0.
- **fix: TLS drain loop** — added inline write flushing and buffer
  compaction inside the SSL drain loop so `WINDOW_UPDATE`s reach the
  peer while we keep reading.
- **fix: body buffer upgraded to 1MB pool** — H2 body accumulation now
  uses the 1MB body buffer pool instead of 64KB regular buffers, with
  correct pool type tracking for release.
- **fix: ingest loop unreachable** — `min_write_slots` exceeded write
  queue capacity, making the H2 processing loop unreachable.
- **fix: guard ALPN h2 selection** — only advertise `h2` in ALPN when
  the `enable_http2` build flag is set.

### io_uring / TLS

- **fix: rearm recv after TLS handshake on native backend** — native
  io_uring backend wasn't rearming the receive SQE after TLS handshake
  completion, causing connections to stall.
- **fix: arm writable event on native backend when TLS write stalls** —
  when `SSL_write` returns `WANT_WRITE`, properly arm a writable event
  instead of dropping the write.

### HTTP/1.1

- **fix: extractQuickLine Connection header fallthrough** — the quick-line
  parser fell through on requests with a `Connection` header, missing the
  fast path.
- **fix: Route.pattern slice after copy** — pattern slices were
  invalidated when routes were copied into the routes array.
- **fix: body_schema validation on fast-path dispatch** — small POST
  bodies dispatched via the fast path now run body schema validation.

### Toolchain

- **chore: upgrade to Zig 0.16.0 stable** — pinned to the stable release,
  fixed release workflow timeout.
- **chore: remove httparena directory** — HttpArena handlers live in their
  own repository now.

---

## 0.1.0-alpha.2 — 2026-05-15

Full-codebase correctness audit: 41 findings across 24 files, 35 fixed.
H1 benchmarks unchanged (165K req/s, +16% vs nginx). H2 throughput gap closed
(82K → 145K rps after preencoded cache + flow control fixes). H2/H3 paths
substantially hardened. Per-route x402 payment gating with optional local
signature verification.

### HTTP/2 Performance

- **perf: `/echo` added to H2 and H3 preencoded caches** — the throughput
  benchmark hits `/echo`, which was missing from the H2/H3 caches. Adding it
  bypasses HPACK encoding, router dispatch, and middleware on the hot path
  (+77% throughput, 82K → 145K rps).
- **perf: combined HEADERS+DATA buffer** — small-body responses pack both
  frames into a single pool buffer, halving buffer acquisitions and write-queue
  entries for the common case.
- **perf: control frame batching** — SETTINGS ACK, PING ACK, and WINDOW_UPDATE
  from a single ingest batch are coalesced into one 256-byte stack-allocated
  write instead of acquiring a pool buffer per 9–17 byte control frame.
- **fix: connection-level flow control deadlock** — `SETTINGS_INITIAL_WINDOW_SIZE`
  only governs per-stream windows (RFC 9113 §6.5.2). The connection-level window
  starts at 65535 and must be raised via WINDOW_UPDATE on stream 0 (RFC 9113
  §6.9.2). Without this, multiplexed POST bodies deadlock after ~65KB of data
  across all streams. Server preface now sends a connection-level WINDOW_UPDATE
  to raise the window to the configured `initial_window_size` (default 1MB).
- **fix: persistent cross-TCP-read body slots** — body-bearing requests whose
  HEADERS and DATA frames span TCP reads now use 32 persistent per-connection
  slots (`PendingH2Body`) with body accumulation via pool buffers. Previously
  only same-batch HEADERS→DATA matching worked.
- **fix: RST_STREAM(REFUSED_STREAM) on slot overflow** — when all 32 pending
  body slots are full, the stream is refused with RST_STREAM(0x7) so the client
  can retry, instead of silently dropping the request.
- **config: `initial_window_size` default raised to 1MB** — reduces
  WINDOW_UPDATE round-trips for multiplexed body-bearing requests.

### x402 Payment Protocol

- **feat: per-route payment configuration** — routes can require payment via
  `.withPayment()` on `RouteBuilder` / `GroupBuilder`. Each route specifies
  price, asset, network, pay_to address, and scheme (`exact` or `upto`).
  `has_any_paid_routes` flag on the router skips payment evaluation entirely
  when no routes are gated.
- **feat: facilitator URL for remote verification** — `x402.facilitator_url`
  in server config points to a facilitator service for payment header
  validation. Parsed into host/port/path at init, with configurable timeout.
- **feat: local signature verification** — `enable-x402-crypto` build flag
  links libcrypto and enables `x402_crypto.zig` for secp256k1 ECDSA
  verification of payment headers without a facilitator round-trip.
- **feat: `HandlerContext.setChargeAmount()`** — handlers using the `upto`
  scheme can set the actual charge amount after computing the result.
- **config: proxy route x402 policies** — proxy routes in the JSON config
  can specify `x402: { price, asset, network, pay_to, scheme }` for payment
  gating on proxied endpoints.

### QUIC / HTTP/3

- **fix: dynamic packet number encoding** — packet numbers now use 1–4 bytes based
  on the distance from largest acknowledged, per RFC 9000 Appendix A. Previously
  hardcoded to 1 byte, causing undecryptable packets after PN 255.
- **fix: CRYPTO frame offset tracking** — handshake CRYPTO frames carry the correct
  stream offset instead of hardcoded 0. Fixes handshake failure with certificate
  chains spanning multiple QUIC packets.
- **fix: FIN preserved on retransmitted STREAM frames** — duplicate STREAM frames
  carrying FIN no longer silently drop the flag; streams transition to half-closed
  correctly under packet loss.
- **fix: multi-DATA-frame H3 request bodies** — POST bodies spanning multiple DATA
  frames are concatenated into a 64KB stack buffer instead of killing the entire
  QUIC connection. Two new tests cover concatenation and slow-path multi-ingest
  with 8KB bodies.
- **fix: MAX_DATA flow control capped at 256MB** — connection-level receive window
  doubling no longer grows unbounded on long-lived connections.
- **fix: connection IDs use OpenSSL CSPRNG** — `RAND_bytes` replaces the
  clock-seeded PRNG for CID and PATH_CHALLENGE generation.
- **fix: remove dead `markAcked` wrapper** — unused recovery helper deleted.

### HTTP/2

- **fix: POST/PUT bodies spanning TCP reads** — HEADERS and DATA frames arriving in
  separate TCP reads no longer hang. Headers are persisted to per-connection slots
  and matched when the DATA frame arrives.
- **fix: static file responses no longer truncated** — `queueFileResponseH2` loops
  on short reads instead of silently truncating files larger than one buffer.
- **fix: CONTINUATION flood mitigation** — CONTINUATION frames capped at 64 per
  header block (CVE-2024-27316).
- **fix: HPACK dynamic table size bounded** — `SETTINGS_HEADER_TABLE_SIZE` and
  dynamic-table size update instructions capped to physical storage size.
- **fix: `max_concurrent_streams` enforced** — configured stream limit checked on
  stream creation.
- **fix: response header array bounds-checked** — prevents OOB writes from upstream
  responses with many headers.
- **fix: `decodeInt` portable to 32-bit** — HPACK integer overflow guard adapts to
  target `usize` width.
- **perf: eliminate double preencoded H2 lookup** — `findAndRefreshPreencodedH2`
  called once per cache hit instead of twice.

### HTTP/1.1

- **fix: request target validated for control characters** — bytes ≤0x1f or 0x7f
  return 400, preventing NUL-byte path truncation in static file serving.
- **fix: pre-encoded error cache checks body match** — custom 404 handler bodies no
  longer silently replaced by the cached template.

### Router

- **fix: bloom filter handles parameterized first segments** — routes like
  `/:tenant/api` no longer 404 due to bloom filter mismatch.

### Proxy

- **fix: `total_ms` timeout enforced** — proxy retry loop checks a wall-clock
  deadline.
- **fix: BSD sendfile `done` flag** — short sends on macOS/FreeBSD no longer report
  "transfer complete."
- **fix: chunked decode uses scratch buffer** — Content-Length matches actual body
  bytes on chunked decode fallback.
- **fix: health check decodes chunked responses** — body comparison decodes
  chunked transfer-encoding before matching.
- **fix: balancer RNG seeded from clock** — random load balancing no longer produces
  identical sequences across forked workers.

### TLS

- **fix: `createContext` errdefer + checked version pinning** — QUIC TLS context
  frees on error and verifies version pinning succeeded.
- **fix: TCP TLS minimum version set to 1.2** — no longer relies on OpenSSL
  build-time defaults.
- **fix: TCP TLS hardening flags** — `SSL_OP_NO_COMPRESSION` and
  `SSL_OP_NO_RENEGOTIATION` set on all TCP TLS contexts.

### Server

- **fix: peer IP cached unconditionally** — `getpeername` runs on every accepted
  connection; IP-based rate limiting works without a proxy.
- **fix: `shutdown_requested` reset on `runLoop` entry** — second `run()` call in
  the same process no longer exits immediately.
- **fix: IPv4/IPv6 detection by `sockaddr.family`** — replaces fragile `addr_len`
  comparison.

### Middleware

- **fix: rate limiter TOCTOU eliminated** — check + info computed under single
  mutex acquisition.
- **fix: logfmt path sanitized** — control characters replaced with `_`, preventing
  log injection.

### Master process

- **fix: rolling restart cycles workers one at a time** — no longer kills all
  workers simultaneously.
- **fix: clean worker exit runs `deinit`** — access logs flushed on clean exit.
- **fix: `nanosleep` EINTR uses remaining time** — interrupted sleeps resume
  correctly.

### Infrastructure

- **fix: epoll fd created with `CLOEXEC`** — no longer leaks to child processes.
- **fix: JSON escaping in benchmark routes** — uses `json_write.writeEscaped`.

---

## Unreleased — targeting `v0.1.0-alpha.1`

**Headline:** swerver is now consumable as a Zig package via `b.dependency` + `b.addModule`. HttpArena benchmark handlers decoupled out of the core server module into a standalone `examples/httparena/` downstream example. QUIC multi-range ACK encoding added for lossy-path throughput. 26 previously-invisible modules now analyzed by the test runner, which surfaced and fixed 8 latent bugs. Public API types have real doc comments. CI runs `test-matrix` on a native Linux runner. Release workflow publishes cross-platform binaries on tag push. No known bugs ship with the tag.

### Packaging
- `build.zig.zon` added (name, version, pinned Zig 0.16.0-dev.2135+7c0b42ba0, paths, empty dependencies) — swerver is now consumable as a Zig package via `b.dependency("swerver").module("swerver")`.
- `build.zig` swapped `b.createModule` → `b.addModule("swerver", …)` so downstream projects can actually import the library.

### JSON hygiene
- New `src/runtime/json_write.zig` with `writeEscaped`, a spec-complete RFC 8259 string escape (control chars as `\u00XX`, hand-rolled to avoid bufPrint error-set drift).
- `src/middleware/access_log.zig`: `formatJson` rewritten to use the shared helper and an offset-based bufPrint pattern (the old 1 KB `safe_path` buffer silently truncated long paths; bumped the output buffer to 4 KB).
- `src/middleware/observability.zig`: `formatJson` and `formatLogfmt` rewritten off the removed `std.io.fixedBufferStream` API onto the offset pattern; new `writeEscapedField` helper.
- `src/middleware/x402.zig`: payment header validation replaced with a typed `parseFromSliceLeaky` into `struct { signature, payload }` (was a fragile substring search for `"signature"`/`"payload"`).
- `src/server.zig`: `loadJsonDataset` converted to a typed `DatasetItem` struct + scoped `ArenaAllocator` (fixing a `page_allocator` leak) and split into a pure `renderJsonDataset` inner function with four unit tests.

### Stdlib 0.16-dev API catchups
- `src/runtime/clock.zig`: new `realtimeNanos() ?i128` wrapper, replacing the removed `std.time.nanoTimestamp()`.
- `src/middleware/observability.zig`: 3 `std.time.nanoTimestamp()` call sites migrated; `std.io.getStdErr().writeAll(output)` replaced with `std.posix.system.write(2, …)`.
- `src/middleware/ratelimit.zig`: 3 `std.time.nanoTimestamp()` call sites migrated; comptime branch-quota bumps for `RateLimiter.init` and `retry_after_strings`.
- `src/middleware/health.zig`, `src/middleware/ratelimit.zig`: removed dead `req.path orelse` / `if (req.path) |path|` paths — `req.path` is non-optional and has been for a while; both files had stale code from a prior refactor.

### Correctness
- `src/quic/sent_ring.zig`: `markAckedRange` now returns `AckResult { largest_sent_time, total_bytes }` so `markPacketsAcked` can feed exact acked-byte counts into the congestion controller instead of a `count × 1200` estimate.
- `src/quic/connection.zig`, `src/quic/frame.zig`, `src/quic/handler.zig`: **multi-range ACK encoding** for 1-RTT packets (RFC 9000 §19.3.1). New `frame.writeAckMultiRange` + `PacketNumberSpace.collectAckRanges` walk the 64-bit receive bitmap backward from `largest_received` and encode up to 32 disjoint ranges of received packets in a single ACK frame. Previously, lossy paths (gaps in the bitmap) forced the peer to retransmit everything below the first gap because we only emitted a single range. Five new unit tests cover single-range, one-gap, two-gaps, output-buffer-limit, and empty-out-delegation-to-firstAckRange. Initial / Handshake packets stay single-range — they rarely see loss.
- `src/middleware/middleware.zig`: fixed latent `std.time.nanoTimestamp()` use in `Context.generateRequestId` (found during the doc comment pass). Now uses `clock.realtimeNanos`. Another one of the bugs that was hiding in lazy-analyzed code — the method had no callers in the current tree, so it never tripped the compile.

### Library surface documentation
- Top-of-file `//!` module doc in `src/lib.zig` with a "Getting started" example, the full public-surface map (core, reverse proxy, config, benchmark helpers), and an explicit stability note about the alpha API surface.
- Doc comments on the public types the launch post encourages readers to open: `Server`, `ServerBuilder`, `Master`, `router.Router`, `router.HandlerContext`, `router.HandlerFn`, `router.RouteBuilder`, `router.GroupBuilder`, `router.RouterError`, `router.RouteResult`, `response.Response`, `response.Body`, `response.BodyType`, `response.Header`, `response.ManagedBody`, `response.ScatteredBody`, `request.RequestView`, `request.Method`, `request.Header`, `middleware.Chain`, `middleware.MiddlewareFn`, `middleware.PostResponseFn`, `middleware.Decision`, `middleware.Context`, `middleware.PreResult`. Each one gets the "what it is / how to use it / lifetime rules" treatment — IDE hover now returns a paragraph instead of a bare identifier.
- `middleware.zig` now has a proper top-level `//!` docblock explaining the pre/post chain design, the cross-protocol identity property, and the zero-allocation discipline.

### HttpArena subscription
- Added `json` to `httparena/meta.json` subscribed tests. The `/json` handler (already in `benchmark_routes.zig`) matches the HttpArena validator's requirements: 50 items, `count` field, `items[].total = price × quantity` rounded to 2 decimals, Content-Type `application/json`. `api-4` was originally queued alongside but scoped out — reading the HttpArena harness shows it's a composite test that requires PostgreSQL via `/async-db?min=X&max=Y`, which is new infrastructure rather than a new handler. See `known-issues-triage.md#3.3` for the written reason.

### Deferred to `v0.1.0-alpha.2`
Three items from the original alpha.1 grind list are explicitly scoped out of this tag with a written reason. None of them ship as silent omissions — each has a named target alpha and a concrete unblock condition:

- **2.1 Reverse proxy benchmarked at HttpArena-level load.** Needs real Linux bench hardware (the Docker Desktop 2-vCPU linuxkit VM can't simulate the 64-core HttpArena shape, and the proxy's failure modes under high concurrency only surface under load). Landing next weekend alongside 2.4 pipelined-512 + 1.2 static-h2 4xx. The alpha.1 README marks the proxy as "functional, benchmarked informally, not yet load-tested at HttpArena scale" — not "experimental."
- **2.11 HTTP/2 optimization pass.** Speculative hot-path rewrites without bench validation aren't worth the review time; this becomes a measure → optimize → re-measure loop once the Linux box is up. The alpha.1 tag ships with swerver at rank 5 on `baseline-h2` and acknowledges the gap directly rather than hiding it. Target for alpha.2: parity with actix / aspnet-minimal.
- **3.7 QUIC cipher suite negotiation (TLS_AES_256_GCM_SHA384 support).** The multi-range ACK half of 3.7 landed. The cipher half needs `Aes256Gcm` code paths in `protectPayload`/`unprotectPayload`, a `Keys.init256` + SHA-384 48-byte-secret `deriveKeysFromSecret` variant, runtime cipher detection via `SSL_get_current_cipher` plumbed from `tls/quic_session.zig` down to every key-derivation call site, and removal of the `setCiphersuites(ctx, "TLS_AES_128_GCM_SHA256")` pin in `tls/ffi.zig`. All four together is multi-day work with real risk of breaking the handshake against real clients, and testing requires a SHA-384-preferring QUIC client. AES-128-GCM is the universal baseline every mainstream QUIC client supports, so this is a feature-breadth gap, not a correctness loss. Revisits post-alpha.

The other Pass 3 items (1.1 upload re-bench, 1.2 static-h2 4xx, 2.4 pipelined-512) are also deferred to alpha.2 for the same reason — they need bench hardware. See `known-issues-triage.md` for the full list.

### Test surface expansion + bug catches
- `src/tests.zig`: structural fix, not a cosmetic one. Zig uses lazy analysis — modules that aren't `_ = module` in a comptime block are *completely invisible to the compiler*, which means bugs inside them go undetected until someone actually calls the affected code. This pass added 26 modules to the comptime list (`config`, `config_file`, `server_builder`, `router`, `middleware/middleware`, `middleware/health`, `middleware/ratelimit`, `middleware/security`, `runtime/clock`, `runtime/io`, `runtime/net`, `runtime/buffer_pool`, `runtime/connection`, `runtime/json_write`, `protocol/http1`, `protocol/http2`, `protocol/http3`, `protocol/huffman`, `protocol/request`, `response/response`, `tls/provider`, `quic/connection_pool`, `quic/connection`, `quic/handler`, `benchmark_routes`, and OS-gated backends `epoll` / `io_uring_native` / `kqueue`), and surfaced 8 latent bugs that had been invisible the entire time:
  - `health.zig` and `ratelimit.zig` had dead `req.path orelse` checks on a non-optional field — only catchable by analyzing those test files.
  - `observability.zig` had 3 `std.time.nanoTimestamp()` call sites plus `std.io.fixedBufferStream` / `std.io.getStdErr()` that wouldn't compile on current Zig — invisible because the module was never analyzed.
  - `ratelimit.zig` `RateLimiter.init` and `retry_after_strings` both blew the comptime branch quota when finally analyzed (required `@setEvalBranchQuota` bumps).
  - Multiple `RequestView{}` test literals were missing a `body` field that had been added in a prior refactor.
  - The stale "excluded because of TLS FFI" comment on `quic/connection`, `quic/handler`, and `protocol/http3` turned out to be wrong — OpenSSL is already linked in the test build, those modules compile fine.
  - The OS-gated split for `epoll`/`kqueue`/`io_uring_native` is documented in `CONTRIBUTING.md` to keep the pattern intact going forward.

## `v0.1.0-alpha.0` — 2026-04-12

HttpArena-internal reference tag, not a public release. Created to give the
HttpArena submission Dockerfile a stable pin while main continued to churn.
Not announced. The first public alpha will be `v0.1.0-alpha.1`.

Key changes since the previous dated entry:

- Separate buffer pool for upload body accumulation (32 × 1 MB body pool per worker, separate from the hot-path request/response pool) — fixes the 4.9 GiB memory exhaustion on the HttpArena upload test at 256 concurrent connections
- `io_uring_native` backend now handles TLS, QUIC, and async writes; default picker choice for non-TLS processes; default picker choice for TLS/QUIC too after a generation-counter bug fix
- Native io_uring backend wiring: heap-allocated `*IoUring` (fixes dangling pointer through `BufferGroup`), custom `.inc=false` provided-buffer ring management (bypasses stdlib's incremental consumption assumption), generation counter fired on connection release (prevents multishot recv CQEs leaking into reused slots)
- `SOCK_NONBLOCK | SOCK_CLOEXEC` passed to multishot accept
- Eliminated per-accept `setsockopt` + `getpeername` syscalls (TCP_NODELAY moved to the listener, getpeername gated on `self.proxy != null`)
- Native recv switched to single-shot to eliminate a mixed-workload race on the accept path
- HTTP/3 body dispatch via defer-until-FIN + zero-copy body path (PR A from `docs/design/8.0-h3-performance-plan.md`) — POST/PUT bodies now work end-to-end over h3 for the first time, verified against `curl --http3-only`
- HTTP/2 POST body dispatch for single-ingest-batch requests (adjacent fix caught during the PR A audit)
- `io_uring` `IORING_SETUP_SINGLE_ISSUER` + `IORING_SETUP_DEFER_TASKRUN` flags — 7× per-core throughput unlock on the HttpArena baseline benchmark (420K → 2.94M req/s at 64-core saturation)
- HttpArena production-tier compliance: removed `disable_middleware` from benchmark configs, removed pre-encoded cache entries for specific benchmark URLs
- Pre-encoded response cache for h1 and h2 hot static endpoints
- TLS for TCP connections (HTTPS for HTTP/1.1 and HTTP/2):
  - `--cert` / `--key` CLI flags and `tls` config section
  - Non-blocking TLS handshake with automatic HTTP/2 upgrade via ALPN
  - TLS-aware read/write path (SSL_read/SSL_write), plain TCP retains writev
  - SIGPIPE ignored for clean TLS connection teardown
- Fix HTTP/2 response headers sent with mixed case (RFC 9113 §8.2 requires lowercase)
- Fix edge-triggered epoll not flushing h2 responses queued during read dispatch
- Fix edge-triggered epoll dropping pending TCP connections (drain accept queue in loop)
- Fix h2 ingest stranding frames when 16-slot frames buffer fills mid-batch
- Fix TLS read path stranding data in OpenSSL's internal buffer (drain until WouldBlock — epoll's edge-triggered mode can't signal SSL-layer buffering)
- Fix SSL_read error handling: ret=0 now distinguishes close_notify from transient errors via SSL_get_error (was incorrectly treating WANT_READ as EOF)
- Set TCP_NODELAY on accepted sockets (eliminates 40ms Nagle delay for h2 multi-frame writes)
- Increase per-connection write queue from 32 to 128 entries for h2 multiplexing
- Streaming request body support (bodies up to 8MB via buffer accumulation)
- Buffer size increased from 16 KB to 64 KB
- Fix edge-triggered epoll stall on large body uploads

## 2026-03-01

- Fix load balancer out-of-bounds on empty server list
- Fix HEAD response sending body bytes
- Fix HTTP/3 packet buffer overflow on large payloads
- Fix QUIC packet number encoding for multi-byte values
- Prepare for public release (gitignore cleanup)
- Multi-worker proxy with SO_REUSEPORT
- Real eBPF maps for per-CPU counters
- Smooth Weighted Round Robin (SWRR) balancer
- DNS resolution for upstream addresses
- QUIC congestion control and flow control improvements

## 2026-02-24

- Benchmark fairness audit (8KB blob to match other servers)
- Add Docker k6 benchmark results to README
- Combine managed body into single write, cache Date header

## 2026-02-22

- Upgrade to Zig 0.16.0-dev.2637
- Protocol compliance and security hardening (stack overflow fix)
- Comprehensive security audit — 53 findings across 4 rounds

## 2026-01-12

- Dependency injection and server composition (`ServerBuilder`)
- Reverse proxy with real TCP I/O

## 2026-01-11

- Spec compliance fixes and benchmark endpoints
- Fix QUIC/HTTP/3 compilation errors
- QUIC/HTTP/3 tier 4 implementation

## 2026-01-10

- HTTP/3 over QUIC, middleware (rate limiting, security headers, metrics, health probes)
- Initial commit — HTTP/1.1 server with kqueue/epoll, zero-copy parsing, buffer pools
