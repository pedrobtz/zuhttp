# zuhttp Design

**Edition:** 2 — normative specification, rewritten 2026-09-25 after v0.1.0
**Target:** R package, CRAN-compatible source package, C core
**Scope:** HTTP/1.1 over HTTP and HTTPS, on each platform's own TLS stack and trust store; HTTP/2 from 0.1.0 (§65, D-96)
**Companion:** [roadmap.md](roadmap.md) — milestones M0–M4 and work packages W1–W22
**History:** [history/zuhttp-design-v1.md](history/zuhttp-design-v1.md) — edition 1 verbatim (4,330 lines), with every spike measurement and "how this landed" narrative

---

## How to read this document

**This edition is a specification, not a log.** Edition 1 grew by accretion —
"an earlier draft…", "how this landed…" — until prose and code disagreed in
places the 2026-09-22 review had to correct one by one (#20). Edition 2 states
what zuhttp *is* and what it *will be*, in the present tense, and moves the
narrative to `history/`. Findings that change the plan go in the roadmap's
findings log; a finding that changes the *specification* changes this file,
in the same commit as the code.

Five rules keep it that way:

1. **Section numbers are stable anchors.** The code cites this document
   ~1,100 times by `§n.m`. No section is ever renumbered or deleted; a section
   whose content is retired keeps its heading and says so in one line.
2. **Every section has a status**, one of **Built**, **Partial**,
   **Planned (Wn)** or **Out of scope**, on its first line. Status never goes
   in a heading (roadmap rule 4).
3. **MUST / SHOULD / MAY** are RFC 2119. A MUST that the code does not meet is
   either a defect with an issue number or a **Partial** status that names the
   gap. It is never silent.
4. **Every decision is a register row.** Prose argues; the register decides.
   A row is **Accepted**, **Proposed** (accepted when the PR that implements
   it merges), **Open** (a question with a named way to answer it) or
   **Rejected**.
5. **Measured beats estimated.** Where a number exists it is quoted with its
   date; where it does not, the section says "unmeasured".

---

## Decision Register

### Accepted (edition 1, carried forward)

| # | Decision | Status | § |
|---|---|---|---|
| D-1 | R prefix `zu_`, response accessors `zu_resp_`; C macros `ZUHTTP_` (internal C prefix: D-66) | Accepted | 1.1 |
| D-2 | No `zuhttp` export may collide with an httr2 export | Accepted | 1.1, 5 |
| D-3 | Separate the TLS protocol engine from trust evaluation | Accepted | 13.1 |
| D-4 | macOS: Secure Transport engine + `SecTrustEvaluateWithError` trust — **superseded by D-63**; Secure Transport was removed in W13 | Superseded | 13.2 |
| D-5 | Windows: Schannel for engine and trust — required, not preferred | Accepted | 13.4 |
| D-6 | Unix: system OpenSSL for engine and trust | Accepted | 13.5 |
| D-7 | Link system zlib; do not vendor miniz | Accepted | 21.1 |
| D-8 | Send `Accept-Encoding: gzip` by default; decode transparently | Accepted | 21.2 |
| D-9 | `zu_resp_raw()` returns decoded bytes | Accepted | 21.2, 31.7 |
| D-10 | HTTP parser: picohttpparser, vendored | Accepted | 8.1 |
| D-11 | URI: vendored subset of uriparser (parse / resolve / recompose) | Accepted | 8.2 |
| D-12 | `ca_file` REPLACES system trust; `ca_extra` ADDS to it | Accepted | 14.2 |
| D-13 | Public-key pinning supported; no custom OCSP/CRL fetching | Accepted | 14.4, 14.5 |
| D-14 | Reject non-ASCII (IDN) hostnames | Accepted | 4 |
| D-15 | Strict framing: reject CL+TE, duplicate CL, non-chunked TE | Accepted | 18.1 |
| D-16 | `zu_resp_header()` returns a character vector, never comma-joined | Accepted | 18.3 |
| D-17 | Redirect method/body rewriting per the §19.1 table | Accepted | 19.1 |
| D-18 | `total` timeout spans all retries and redirects | Accepted | 24.3 |
| D-19 | The client is always a named `client =` argument | Accepted | 31.3 |
| D-20 | Policy objects (`retry =`) are distinct from `middleware =` | Accepted | 31.13 |
| D-21 | Interrupt safety: external-pointer ownership + `R_UnwindProtect` | Accepted | 25.2 |
| D-22 | The PID guard covers the pool **and** the trust evaluator | Accepted | 26.4 |
| D-23 | Clients lazily re-create pools after serialization | Accepted | 26.5 |
| D-24 | Body rewindability is a checked property | Accepted | 28.2 |
| D-25 | `jsonlite` in Suggests; pluggable JSON backend | Superseded by D-88 (2026-10-30) | 31.7 |
| D-26 | Conditions built with base R; no rlang | Accepted | 34.3 |
| D-27 | Redaction is one policy applied at every egress | Accepted | 42 |
| D-28 | zuhttp's own tests use the `zuh_stream` mock, not the R transport mock | Accepted | 50.1 |
| D-29 | Concurrency, if ever built, integrates with `later` — **not before 1.0 (D-67)** | Proposed | 30.2 |
| D-30 | DNS is not interruptible in 0.x; documented — **superseded by D-59 when W14 lands** | Accepted | 8.4, 25.4 |
| D-31 | Revocation checking off by default, opt-in | Accepted | 14.5 |
| D-32 | HTTPS in a forked child raises an actionable error, never a segfault | Accepted | 26.4 |
| D-33 | `check = TRUE` by default: 4xx/5xx raise | Accepted | 31.14 |
| D-34 | `base_url` is joined textually, not resolved per RFC 3986 | Accepted | 31.3 |
| D-35 | Three-state policy merge: absent inherits, `NULL` resets, value overrides | Accepted | 31.9 |
| D-36 | The live pool hangs off the client as an attribute environment | Accepted | 26.5 |
| D-37 | Pooling is on by default; `zu_client(pool = NULL)` opts out | Accepted | 26.2 |
| D-38 | `zu_pool_stats()` is exported, so reuse is observable | Accepted | 26.2 |
| D-39 | The §42.1 secret-parameter list is extended for the cassette egress | Accepted | 42.1, 37 |
| D-40 | A cassette's match key is computed from the redacted request | Accepted | 37 |
| D-41 | Cassettes are written uncompressed, so a byte-level canary means something | Accepted | 37, 42.4 |
| D-42 | Retrying is off by default (`attempts = 1`) | Accepted | 33 |
| D-43 | Retry admissibility is decided once, before the first attempt | Accepted | 33.1 |
| D-44 | The retry loop sits inside middleware | Accepted | 31.13 |
| D-45 | The response sink argument is `path =`; `file =` is a request body | Accepted | 27, 31.6 |
| D-46 | The body path lives in `zuh_body.c`, so it is mock-testable | Accepted | 27, 50.1 |
| D-47 | A callback is caught on error and interrupt only. **Amended by D-99** (2026-11-05): every non-local exit is stopped at the call, and only those R would have taken without zuhttp in between are resumed | Accepted | 27.3 |
| D-48 | Proxying is disabled with `proxy = FALSE`, not `NULL` | Accepted | 20.1, 31.9 |
| D-49 | `verify` is a merged policy argument; `zu_tls()` carries `ca_file`, `ca_extra`, `pins`, `revocation`, `min_version` | Accepted | 14.1, 31.9 |
| D-50 | `redirect.followed` carries the resolved target, built like `final_url` | Accepted | 35.3 |
| D-51 | A URL enters the trace only through `zuh_trace_add_url()`, which redacts in C | Accepted | 35.3, 42.2 |
| D-52 | `final_url` is redacted in the engine | Accepted | 42.1, 42.2 |
| D-53 | One response sink: `path` and `callback` are mutually exclusive | Accepted | 27.1 |
| D-54 | zuhttp consumes no `zu*` sibling in 0.x; internal C moves off `zu_` | Accepted 2026-09-25; the first half amended by D-88 | 5.1 |
| D-55 | Features deferred from 0.1.0 target 0.2.0; 0.1.x is fixes only | Accepted 2026-09-25 | 57 |
| D-56 | An unhonourable `zu_tls()` setting raises `zu_tls_unsupported_error` before any I/O, from a per-backend capability mask in C | Accepted 2026-09-25 | 14, 34.1, 39 |

### New in edition 2

Each row is decided here and implemented by the named work package; it is
accepted when that work package's PR merges.

| # | Decision | Status | § | Work |
|---|---|---|---|---|
| D-57 | Timeout phases are **`connect`**, **`read`**, **`write`** and **`total`**. `connect` covers TCP and the TLS handshake (per hop, elapsed); `read`/`write` are inactivity timers; `tls` and `pool` are dropped | Proposed | 24.1 | W7 |
| D-58 | Defaults: `total = 30` s, `connect = 10` s, `read`/`write` unset (bounded by `total`). §24.5's 300 s is rejected: 30 s is what shipped and what an API client wants | Proposed | 24.5 | W7 |
| D-59 | DNS becomes cancellable: `getaddrinfo()` on a **detached helper thread** that never touches R, handing its result back through a pipe the poll loop watches. A scoped exception to §29.1, the same model as libcurl's threaded resolver | Proposed | 8.4, 25.4, 29.1 | W14 |
| D-60 | SubjectPublicKeyInfo is extracted by **one project-owned, bounded DER walker** shared by the macOS and Windows backends; the digest comes from the platform (CommonCrypto, CNG). The walker is fuzz target 11 | Proposed | 14.4 | W9 |
| D-61 | Windows custom trust: `ca_file` builds a chain engine with an exclusive root store; `ca_extra` evaluates against the system engine first and, on an untrusted-root result only, against an exclusive-root engine over the extra store | Proposed | 14.3 | W8 |
| D-62 | Revocation stays **platform-provided**. OpenSSL refuses `revocation = TRUE` unless `zu_tls(crl_file = )` supplies CRLs; zuhttp never fetches OCSP or CRLs, and offers no soft-fail mode | Proposed | 14.5 | W10 |
| D-63 | macOS uses **Network.framework**, Apple's native, non-deprecated TLS, with trust still from our `SecTrustEvaluateWithError`. Direct HTTPS works on every macOS that R supports; HTTPS **through a proxy requires macOS 14**. Secure Transport is removed rather than kept as a fallback, because keeping it would keep the `--as-cran` NOTE. zuhttp vendors no TLS library; a bundled engine, if ever needed, comes from **`zucrypt`** | Accepted 2026-09-26 (maintainer; measured in `spike/network-framework/`) | 13.2, 5.1, 56 | W13 |
| D-71 | On macOS an HTTPS stream is **dialled** by the TLS backend (`zuh_tls_dial()`, `ZUH_TLS_CAP_DIALS`), which does TCP, DNS and CONNECT itself; everywhere else, and for plain HTTP, the engine still opens the socket and the backend wraps it | Accepted 2026-10-29 (W13) | 9, 13.2, 20.3 | W13 |
| D-64 | Windows TLS 1.3 ships only behind a CI job that proves the local `SCH_CREDENTIALS` / `TLS_PARAMETERS` layout equals MSVC's; otherwise Windows stays TLS 1.2 and scope cut 4 is recorded as taken | Proposed | 13.4, 47.4 | W15 |
| D-65 | Export surface: exactly the **14** removals in §53, leaving **61** functions (75 before W3); every condition also inherits **`zuhttp_error`**, directly above `error`. Amended 2026-10-29 by the maintainer: `zu_redact_headers()`, `zu_redact_params()` and `zu_set_json_backend()` stay exported, because each is the only supported way to do what it does | Accepted 2026-10-29 (W3) | 34.1, 53 | W3 |
| D-66 | Internal C identifiers are `zuh_` / `ZUH_`; only `R_init_zuhttp` is exported from the shared object | Accepted (W2) | 1.1, 11 | W2 |
| D-67 | No asynchronous or concurrent requests before 1.0 (answers §62 Q15 for 0.x). R connection sinks (§27.5) are **rejected** — `callback` covers them. Client certificates are post-1.0, on demand | Proposed | 27.5, 30, 38 | — |
| D-68 | Default `redirects` is **10**, as §19.4 always said; the shipped default of 1 was a leftover of the §63.2 slice. An exhausted chain raises `zu_too_many_redirects`; `redirects = 0` returns the 3xx | Accepted 2026-09-26 (#55) | 19.4, 31.9 | — |
| D-69 | The decompression-ratio limit is enforced by default (`max_decompression_ratio = 1000`, `ZUH_MAX_DECOMPRESSION_RATIO`), as §21.4 requires. A stop at either cap names the cap that was binding | Accepted 2026-10-29 (W6) | 21.4, 40 | W6 |
| D-70 | Process: CI runs on every pull request; one PR per work package; a work package's test lands before or with it, `skip()`ped with the package named until then | Proposed | 50 | W1 |
| D-72 | A **connection seam**, `zuh_get_opts.dial`: NULL opens real TCP (always, in the package); set, it supplies every connection while everything above it runs for real. It is how the offline suite and fuzz target 10 drive the whole engine | Accepted 2026-09-26 (#58) | 50.1 | — |
| D-73 | Bytes received **past a response's framing** — after `Content-Length`, after a chunked body's trailers, or on a bodiless response — keep that connection out of the pool | Accepted 2026-09-26 (#58) | 26.3 | — |
| D-74 | The interrupt checkpoint runs `R_CheckUserInterrupt()` under `R_tryCatch` and keeps the condition: a user interrupt becomes `zu_interrupted_error`; any other error raised there (a time limit) is re-raised unchanged after the engine unwinds. Its context lives in a per-call slot, never in a pooled stream | Accepted 2026-09-26 (#57) | 25.2 | — |
| D-75 | A client derived with **different `pool` settings gets a pool of its own**; any other derived client shares its parent's. One shared slot made parent and child each rebuild the pool the other had built, dropping every idle connection on each alternation | Accepted 2026-09-26 (#74) | 26.5, 31.10 | — |
| D-76 | A compressed body succeeds only if its **stream is complete** when the framing ends: every framing mode then asks the decoder, and a stream cut short is `zu_body_decode_error`. Consecutive gzip members are all decoded (RFC 1952 §2.2); bytes after a deflate stream are malformed. An empty body under a coding decodes to nothing, successfully | Accepted 2026-09-28 (#77) | 21.5 | — |
| D-77 | A redirect that will be followed has its body **drained undecoded**; a body that cannot be drained — over `max_redirect_body` or cut short — closes the connection and the redirect is still followed. Timeouts and interrupts still stop the request | Accepted 2026-09-28 (#77) | 19.5 | — |
| D-78 | **The body decides a request's framing.** A caller `Transfer-Encoding` header is refused, and a caller `Content-Length` that does not match the body is refused, both before connecting; a matching one is accepted. The engine emits the framing of each hop's own body, so a length never outlives a 303 that dropped the body | Accepted 2026-09-28 (#77) | 17.4 | — |
| D-79 | **One list of secret headers.** A cross-origin redirect strips exactly the headers §42.1 redacts — the defaults and any configured with `zu_redact_headers()` — so a header hidden from every printout is never sent to an origin the caller did not name | Accepted 2026-09-28 (#77) | 19.2, 42.1 | — |
| D-80 | A download's **temporary file is created exclusively** beside the destination, trying `<path>.zudl<pid>` then `.1`, `.2`…; nothing already at a candidate name is opened, so a planted symlink or a second download to the same path is never written through | Accepted 2026-09-28 (#77) | 27.1 | — |
| D-81 | **No automatic retry after a callback has received bytes.** The callback API has no attempt boundary, and delivered bytes and their side effects cannot be taken back; an attempt that delivered nothing is retried as before | Accepted 2026-09-28 (#77) | 33.1 | — |
| D-82 | **0.1.0 is the first CRAN submission, and a version is tagged only after CRAN accepts it** (tagging superseded by D-111). 0.1.0 takes what shipped plus W1, W2, W3, W6, W13 and W16: the one `--as-cran` NOTE (Secure Transport's pragma) goes with W13, and exports and defaults change while nothing depends on them. CI through `pedrobtz/r-actions` stands in for win-builder, the macOS builder and R-hub. D-55 applies from acceptance on | Accepted 2026-10-29 | 47, 57 | W1, W16 |
| D-83 | **Pipeline argument names.** A pipeline setter names its value for the quantity it sets — `zu_req_timeout(req, total)` (§24.1), `zu_req_redirects(req, max)` — and matches the one-shot argument when it is the same object: `zu_req_callback(req, callback)` and `zu_body_file(req, file)`, the latter because `path =` is always a response destination (D-45) | Accepted 2026-10-30 (#111) | 31.4, 31.6 | — |
| D-84 | **A response header value is UTF-8 only if it is valid UTF-8**; any other bytes (obs-text) reach R as Latin-1, RFC 7230's nominal charset and the one in which every byte is a character. Marking them UTF-8 made `nchar()`, `grepl()` and `print()` fail | Accepted 2026-10-30 (#92) | 18.3 | — |
| D-85 | **Request headers are bounded by the 64 KiB header block alone.** §40's per-field limits defend against an untrusted response and do not apply to what the caller sends; a rejected request header is named (never its value) and refused as `zu_http_parse_error` before connecting | Accepted 2026-10-30 (#95) | 17.1, 40 | — |
| D-86 | **Only §34.1 classes reach R.** The stream signals `ZUH_ERR_CLOSED` and `ZUH_ERR_WOULDBLOCK` have no class and arrive as `zu_io_error`. On OpenSSL a TCP close without `close_notify` is end of stream while reading, as on Schannel and Network.framework (a truncated length-framed or chunked body is still caught by the framing), and a handshake failure during the handshake | Accepted 2026-10-30 (#99) | 18.1, 34.1 | — |
| D-87 | `zu_redact_headers()` and `zu_redact_params()` **keep their names**: they register names to redact, as their titles say, and an alias with a configuring verb would grow the §53 export surface for no new behaviour | Accepted 2026-10-30 (#112) | 42.1, 53 | — |
| D-88 | **JSON is `zujson`'s, in Imports; XML and HTML are `zuxml`'s and `zuhtml`'s, in Suggests.** `zujson` was written for zuhttp (raw bytes in and out, a documented type mapping, vendored parser, no R dependencies), so JSON works with nothing else installed and `zu_set_json_backend()` still replaces it. `zu_resp_xml()` and `zu_resp_html()` join 0.1.0. Supersedes D-25; amends D-54's "consumes no sibling" and §1's "no hard R dependencies" | Accepted 2026-10-30 | 1, 5.1, 31.7, 53 | — |
| D-89 | **HTTP/2 through vendored nghttp2 `lib/`**, in 0.1.0 (D-96; this row first placed it after 1.0) (1.71.0, MIT; 23,133 raw lines of `.c`, 20,281 code lines by `tools/check-code-lines`' method, measured 2026-11-03). Supersedes §60's "not implemented" text: its four conditions are met by gRPC for Spark Connect (RFC 0069, RFC 0070). nghttp2 is vendored under §48, so it counts against §51.3's total-C row and never the project-owned row; HTTP/2 is written in project C under no circumstance (Appendix A.9) | Accepted (maintainer 2026-11-03; built in W20, 2026-11-04) | 60, 65, 48, 51.3 | W20 |
| D-90 | **ALPN offers `h2` then `http/1.1` on every TLS connection by default**; `zuh_tls_config.alpn` is a comma-separated list, and the negotiated protocol is reported by `zuh_tls_info`, `zu_resp_connection()` and `zu_info()`. Cleartext HTTP/2 (h2c) is prior knowledge only, on an explicit client option, and zuhttp never sends an `Upgrade: h2c` | Accepted (built in W20, 2026-11-04) | 65.1, 13.3, 15, 26.1 | W20 |
| D-91 | **Response trailers are exposed** by `zu_resp_trailers(res, name = NULL)`, with `zu_resp_header()`'s semantics (D-16) and §40's limits, for HTTP/2 and chunked alike. Revises §18.2's "discarded". A Trailers-Only HTTP/2 response is headers with an empty body, never an error | Accepted (built in W21, 2026-11-04) | 65.3, 18.2, 40 | W21 |
| D-92 | **A pull-based response stream, `zu_resp_read(res, n)`, is the one exception to §31.8**: `zu_perform(stream = TRUE)` returns after the headers, and the caller reads the body in bounded pieces, with `max_body` still enforced and the HTTP/2 window replenished as the caller reads. Mutually exclusive with `path` and `callback` (D-53) | Accepted (built in W21, 2026-11-04) | 65.4, 31.8, 27.1 | W21 |
| D-93 | **`zu_resp_abort(res)` is the explicit cancellation**, from 0.1.0 (D-96): `RST_STREAM(CANCEL)` on that stream with the connection kept poolable over HTTP/2, a closed connection over HTTP/1.1 (§26.3). A callback returning `FALSE` (§27.2) has the same meaning. Revises D-67's "not before 1.0" to "in 0.1.0" for this one token | Accepted (built in W21, 2026-11-04) | 65.5, 25.5, 27.2 | W21 |
| D-94 | **Keepalive PING** on idle HTTP/2 connections, `zu_pool(keepalive_time, keepalive_timeout)`, replaces the §26.2 readability probe for them: an idle h2 connection with no PING ACK inside `keepalive_timeout` is evicted | Accepted (built in W21, 2026-11-04) | 65.6, 26.2 | W21 |
| D-95 | **A streaming request body** (a function yielding raw vectors), after W21, for client-streaming gRPC. Revises §28's "not planned"; amends D-78 and §17.4 for this body alone, which is sent chunked over HTTP/1.1. Not rewindable (§28.2), so never retried or replayed across a 307/308 | Accepted (built in W22, 2026-11-04) | 65.7, 28, 17.4 | W22 |
| D-96 | **HTTP/2 ships in 0.1.0, the first CRAN submission**, not in 1.1.0 after 1.0 as D-89 first placed it. `zugrpc` and `zuspark` would otherwise wait on four more zuhttp releases at CRAN's six-week floor and on the 1.0 gate's external review; nothing in M1–M3 is a prerequisite of W20–W22, which touch the engine, pool and response object that exist now. Extends D-82's M0 list with W20, W21 and W22, and the 1.0 security review (W19) covers nghttp2 and the driver. D-89 to D-95 keep their content and only their timing changes. Cost accepted: the first submission carries a vendored library of about 20k code lines, and R-19's fallback (HTTP/2 off on a flavour whose symbol scan fails) must hold before submitting, not after | Accepted (maintainer, 2026-11-04) | 60, 65, 57 | W20, W21, W22 |
| D-98 | **`zu_resp_trailers()` is `NULL` until the body has ended cleanly**, and stays `NULL` after an abort or a failure, whose trailers are unknown; an empty named vector means the stream ended with none. The same for native, mock and cassette responses: `zu_response(trailers = )` builds one (review #167) | Accepted 2026-11-05 (maintainer) | 65.3, 31.8 | review |
| D-99 | **R callbacks (body callback, request body function) run under `R_UnwindProtect`**, whose cleanup longjmps back to the calling C frame; the engine unwinds normally, then the `.Call` resumes the jump with `R_ContinueUnwind()`. Replaces `R_tryCatch` on `error`/`interrupt`, which let a warning under an exiting handler, a restart or a `return()` jump through nghttp2 (review #141) | Accepted 2026-11-05 | 27.3, 65.7 | review |
| D-97 | **The project-owned C budget is 10,000 code lines**, raised from 8,000; the abort threshold stays at 12,000. HTTP/2 (D-96) brought the 8,000 into 0.1.0 with W20 at 7,989 and W21, W22 and M1 still to add: about 500 lines for the HTTP/2 accessors, keepalive and the streaming body (W20 cost about 200 around a 450-line driver), and the §51.3 estimate of 900 for W7–W14, so about 9,400. 10,000 holds that with a margin; raising it to 12,000 would remove the warning R-4 exists to give. The budget is a trigger to cut, not a target to fill | Accepted (maintainer, 2026-11-04) | 51.3, 61, B (R-4) | W20 |
| D-100 | **A bodiless `POST`, `PUT` or `PATCH` sends `Content-Length: 0` over HTTP/1.1** (RFC 9110 §8.6), as curl and Go do; some servers answer its absence with 411. `GET`, `DELETE` and the other methods send no framing header for no body, and over HTTP/2 the end-of-stream flag says it. Amends D-78 for the empty body, which it had not addressed | Accepted 2026-11-07 (#179) | 17.4 | review |
| D-101 | **One header-size rule and one class for every response block.** A field costs its name, its value and 32 bytes (RFC 9113 §6.5.2), and a block — an HTTP/1.1 head, an interim 1xx, chunked trailers, an HTTP/2 HEADERS or trailer block — is refused past `max_header_bytes` of them; HTTP/2 pseudo-header fields cost nothing, so one field list costs the same on both protocols. HTTP/1.1 also bounds a head or trailer section, and a CONNECT reply, at `max_header_bytes` of wire bytes, since the status line and whitespace are not fields and the parser needs the block contiguous (§8.1); only those first bytes are parsed, so the outcome never depends on where reads split. Every response header limit (size, count, name, value, wire) is `zu_http_parse_error`; the CONNECT wire bound stays `zu_proxy_error` (§20.3). Replaces HTTP/1.1 heads charging 4 bytes a field, excluding the status line and raising `zu_body_limit_error`, and HTTP/2 counting `:status` against the limit it advertised. Being looser than the advertised `SETTINGS_MAX_HEADER_LIST_SIZE` by the pseudo-headers is harmless: the server is never refused what it was told it could send | Accepted 2026-11-10 (#257, #258, #259) | 40, 18.4, 65.2, 65.3 | review |
| D-102 | **No backend resumes a TLS session.** Each connection is a full handshake whose certificate is evaluated against that request's trust settings. Network.framework resumed from a process-wide cache by default, and a resumed handshake skipped the verify block, so a request after a `verify = FALSE` one to the same server was accepted unverified (#307); it now calls `sec_protocol_options_set_tls_resumption_enabled(false)`. OpenSSL builds an `SSL_CTX` per connection and keeps no cache; Schannel verifies the remote certificate after every handshake, resumed or not. Resumption, if §62 Q19 ever adopts it, must key the cache on the whole trust configuration and re-evaluate trust on resume | Accepted 2026-11-11 (#307) | 51.1, 13, 14 | review |
| D-103 | **A certificate names a host only in its subjectAltName, and every chain fault is `zu_tls_certificate_error`.** No backend falls back to the subject CN (RFC 9110 §4.3.4). OpenSSL did, and now sets `X509_CHECK_FLAG_NEVER_CHECK_SUBJECT`; Schannel's SSL policy did too, and now a DNS host needs a dNSName SAN, after which the policy matches SANs only (#308). A server certificate is one valid for serverAuth: Schannel requested no usage of its chain and accepted a clientAuth-only leaf, and now requests `szOID_PKIX_KP_SERVER_AUTH` (#309). Any verification failure other than a name mismatch or a pin is the certificate class, whatever the backend's code says: issuer, validity, EKU, key size, chain length (OpenSSL listed six codes and sent the rest to `zu_tls_handshake_error`, #309). The handshake class is for a handshake that failed with verification passing or not reached | Accepted 2026-11-11 (#308, #309) | 14.6, 34.1 | review |
| D-104 | **`pins` with `verify = FALSE` is refused** with `zu_tls_unsupported_error`, before DNS or TCP (`zuh_tls_config_check()`, called from R with the request's merged `verify` and again inside each backend's connect). §14.4 makes a pin additive to verification, and every backend installs its pin check with its verifier, so with verification off the pin was silently ignored (#310). Pinning without verification, as curl's `--pinnedpubkey` with `-k` does, would be a new feature, not this one | Accepted 2026-11-11 (#310) | 14.4, 14.1 | review |
| D-105 | **The decompression ratio is output over input consumed so far**, checked as inflate runs, so the verdict is the same however the bytes arrive. Input was counted when offered, before inflating: a body fed whole had its incompressible tail credited while its zeros were still decoding and passed, and the same body in pieces was refused (#327). A body whose overall ratio is under the cap but whose prefix decodes past it, such as a long run of zeros before random bytes, is now refused at every split: a streaming decoder cannot know what follows | Accepted 2026-11-11 (#327) | 21.4, 40 | review |
| D-106 | **Query, form and header values are formatted one value at a time, as the server should read them.** A character value is sent as its UTF-8 bytes, unpadded; a factor as its labels; a double as the shortest decimal that reads back as the same number (what `zu_body_json()` sends), never rounded to 7 digits or written as `1e+05`; a repeated query name keeps every value in order. A request header has one value per name: a vector value or a name given twice is an error rather than a guess (`unlist()` had invented `X-V1`/`X-V2` and dropped the second of a repeated name). Text marked `unknown` in a C locale is taken as UTF-8 bytes, not escaped. Found by a bug hunt's emit slice | Accepted 2026-11-11 | 17, 31.9 | review |
| D-107 | **A redirect that drops the body drops the headers that describe it** on every later hop: the Fetch standard's request-body headers and the body digests (§28.3). A 303 turned a POST into a GET and the GET still carried the POST's `Content-Type`, `Content-Encoding` and `Content-MD5` (the bug hunt's emit slice). Other caller headers stay, `Idempotency-Key` included; a 307 or 308 resends the body and keeps them all | Accepted 2026-11-11 | 19.1, 28.3 | review |
| D-108 | **A connection closed before any response byte is an I/O failure, and a stale pooled one is retried once inside the engine.** EOF with nothing read was `zu_http_parse_error`, which no policy retries, so a keep-alive connection the server dropped between the pool's liveness probe and the request failed the call (the lifecycle slice). It is `zu_io_error` now, retryable by `zu_retry()`; and on a reused HTTP/1.1 connection the engine retries once on a fresh one, uncounted, for any method when the write failed and for an idempotent method (RFC 9110 §9.2.2) when the server closed after reading. A streamed body is never resent. Bytes of a head followed by EOF stay `zu_http_parse_error` | Accepted 2026-11-11 | 33.2, 26 | review |
| D-109 | **R-layer values and settings are read as written or refused by name** (the bug hunt's R-layer slice). Instants go out in UTC whatever their class, with their fraction of a second; a classed value (a Date, a factor) is its text, in a query or a header; session options (`OutDec`, `digits`) never reach the wire. `zu_client_update()` can erase a client's last header or query parameter, an `Authorization` included. `base_url` is one URL or `NULL`, and `retry` a `zu_retry()` policy, each refused by name otherwise. A printed client redacts its `base_url` (§42.2). An `Idempotency-Key` of `NA` is an erase, so it does not make a POST replay-safe. Timeouts round up to whole milliseconds, never down to none. `on_invalid = "substitute"` writes a NUL byte as `<00>`. `user_agent` is one string or `NULL`, `zu_retry()`'s flags and `replay_safe` are `TRUE` or `FALSE`, each refused by name; an explicit `Content-Type = NA` sends none even for a JSON or form body; a quoted media-type parameter may hold a `;`; `zu_resp_check()` redacts the URL it names. A mock or cassette body reaches a `callback` as one chunk, as a native one does (a `path` is still not written by a mock); a cassette in `auto` mode records a retry instead of replaying the attempt it retries | Accepted 2026-11-11 | 31.9, 42.2, 33.1, 24 | review |
| D-110 | **Credentials in a request URL are refused** with `zu_url_error`, before anything is sent, and so is a redirect to such a URL; the message never repeats them. They were dropped silently, so the request went out unauthenticated with no sign why (#331). RFC 9110 §4.2.4 forbids a client to send userinfo in an http(s) target, and URLs are where credentials leak. A proxy URL keeps its userinfo, which is how proxy credentials are given (§20.4). Accepting them as Basic credentials could be added later without breaking anyone; the reverse could not | Accepted 2026-11-11 (maintainer, #331) | 8.2, 20.4, 42 | review |
| D-111 | **A version is tagged when it is submitted, and the tag follows the last submission.** Committing `CRAN-SUBMISSION` runs `cran-release.yaml` (r-actions' `cran-release.yml`), which tags the commit the file names with the bare version (`0.1.0`), publishes the GitHub release from that version's `NEWS.md` section and opens the `.9000` bump pull request; a resubmission of the same version moves the tag. Supersedes D-82's "tagged only after CRAN accepts it": D-82 predates the shared workflow (r-actions, 2026-11-04), and a manual post-acceptance tag is the step zukomp skipped for three weeks. CRAN refuses a version it already publishes, so the last submission of a version is the only one it can have accepted. The bump pull request still merges only after acceptance | Accepted (maintainer, 2026-11-12) | 47 | M0 |
| D-112 | **Cloud object stores' credentials are defaults of §42.1.** Matching is exact, so `X-Amz-Signature` was not `signature`: presigned URLs and AWS session tokens printed in clear, and by D-79 the token headers followed a redirect to another origin. The names are listed rather than matched by prefix, because their neighbours (`X-Amz-Date`, the key's MD5) are what a signing error is debugged with | Accepted 2026-12-29 (#368) | 19.2, 42.1 | — |
| D-113 | **A URL in a header's value is redacted, and so is a URL's fragment.** `Location`, `Referer`, `Link` and `x-ms-copy-source` printed presigned URLs whole. Every displayed value goes through the URL redactor, not a list of names, since any header may hold a URL and the redactor leaves other text alone. OAuth's implicit flow returns its token in `Location`'s fragment, which was copied untouched. The accessors still return the real value | Accepted 2026-12-29 (#370) | 42.1, 42.2 | — |
| D-114 | **The request a response keeps is a redacted copy.** `resp$request` held the request as sent, so `saveRDS()`, or sending the response to a parallel worker, wrote out every credential that printing hid. It now goes through the one request walker. Keeping only the method and URL was the alternative; the copy keeps the resolved policy and the body for whoever debugs the response. Code that read a secret from `resp$request`, or performed it again, now meets `<redacted>` | Accepted 2026-12-29 (maintainer, #359) | 42.2, 42.3 | — |
| D-115 | **Network.framework's HTTP CONNECT functions are looked up at run time**, with `dlsym()`, through types zuhttp declares itself; a test holds those types to the SDK's. The macOS that runs zuhttp then decides, not the SDK that built it. A direct call does not compile on the macOS 11 SDK of CRAN's Intel and oldrel builders (#356). Compiled out there, it left binaries that refused proxied HTTPS on every macOS and blamed the user's (#365). Guarded by `__builtin_available`, it needs a function of clang's runtime library when the deployment target is below 14; Posit Package Manager's binary lacked that function and did not load (#364). All three functions or a refusal: the macOS 12 and 13 SDKs list `nw_proxy_config_set_username_and_password`, undocumented, without the other two | Accepted 2026-12-29 (#364, #365) | 13.2, 20.3 | — |

---

## Part 1 — Scope and Positioning

### 1. Executive Summary

**Status:** Built (0.1.0).

zuhttp is a small HTTP/1.1 client for R that uses the platform's own TLS stack
and trust store instead of bundling cryptography or a CA bundle, and has one
hard R dependency, its sibling `zujson` (D-88). It competes with the `curl` package at the transport
layer for the common case — HTTPS requests with system trust, redirects,
streaming, timeouts, proxies, cancellation, structured errors — and does not
try to be libcurl.

It is built from: project-owned C (framing, pool, redirects, proxy, sinks,
three TLS backends, R glue), vendored picohttpparser (D-10) and a uriparser
subset (D-11), system zlib (D-7), and the platform TLS stack (§13).

Measured 2026-09-25: 6.4k code lines of project-owned C (9.3k raw), 7.9k raw
lines vendored, 3.4k lines of R, 75 exports, 1,630 offline C checks (the
engine included), 247 `test_that()` blocks before the local-server suites of
2026-09-26, ten fuzz targets. Combined line coverage of project-owned C: 91.9%
on macOS, 89.4% on Linux (`tools/coverage/`, floors enforced in CI).

#### 1.1 Naming conventions

| Surface | Prefix | Example |
|---|---|---|
| R functions | `zu_` | `zu_get()`, `zu_client()` |
| R response accessors | `zu_resp_` | `zu_resp_status()` |
| R condition classes | `zu_`, root `zuhttp_error` (D-65) | `zu_tls_certificate_error` |
| C identifiers, internal | `zuh_` / `ZUH_` (D-66) | `zuh_stream`, `ZUH_ERR_TLS` |
| C macros | `ZUHTTP_` | `ZUHTTP_NO_COMPRESSION` |

`zu_resp_` exists because httr2 exports `resp_status()` and friends and the
two packages are attached together (D-2). The C prefix is not `zu_` because
`zu_` / `ZU_` is `zukomp`'s public ABI: until W2, zuhttp's `ZU_OK` and
`zu_buffer` collided with `zukomp.h` (D-54, #15). `tools/check-c-prefix` keeps
`zu_` out of C code, and `tools/check-zukomp-headers` compiles zuhttp's
headers beside zukomp's. Never `zu_int_`, which is also zukomp's.

#### 1.2 Honest claims

Three claims remain unsubstantiated and MUST be measured or withdrawn before
1.0 (W18): "smaller native code than the alternative" (false on Linux, where
`curl` links system libcurl), "competitive performance" (unmeasured, §51), and
"a possible httr2 backend" (outside this project's control, §5).

### 2. Motivation

**Status:** Accepted rationale.

Most R packages need less than libcurl: reliable HTTPS with system trust,
redirects, streaming, timeouts, proxies, cancellation and useful diagnostics.
zuhttp serves that narrower need with a smaller, auditable architecture,
R-native conditions, first-class cancellation, mockable transports and
built-in observability.

### 3. Goals

**Status:** Partial — see the MUST list for the three open items.

#### 3.1 Primary goals

zuhttp MUST support HTTP/1.1 over HTTP and HTTPS; any method; request headers;
request bodies from memory and files; response bodies to memory, files and
callbacks; `Content-Length` and chunked framing; redirects; gzip and deflate;
IPv4 and IPv6; HTTP proxies and HTTPS over CONNECT with the §20.1 environment
variables; system TLS and system trust on every platform; custom CAs;
configurable verification; connection reuse; bounded resources; structured
timings and error classes; a pluggable transport; R-level middleware; CRAN
source builds; safety across `fork()` and serialization; and no httr2 masking.

**Open against this list:** phase-specific timeouts (§24, W7); custom CAs on
Windows (§14.3, W8); cancellation during DNS (§8.4, W14). R connection sinks
were in this list in edition 1 and are removed (D-67).

#### 3.2 Secondary goals

Built: safe retries with idempotency and `Retry-After` (§33), record/replay
(§37), tracing hooks (§35), pool metrics (§26.2), Basic and Bearer via headers
(§38). Not yet: client certificates (post-1.0, D-67), OpenTelemetry (§59),
Unix-domain sockets (§59).

### 4. Non-Goals

**Status:** Accepted.

| Not supported | Why, and what to do instead |
|---|---|
| HTTP/3 | §60. HTTP/2 is planned for 0.1.0 (§65, D-96). |
| WebSockets | Different lifecycle; a separate package could reuse the stream layer. |
| Persistent cookie jars | §22. |
| HSTS persistence, Alt-Svc, DNS-over-HTTPS | Durable client state; system resolvers are the predictable default. |
| Multipart, full MIME | §23. A body encoder if ever, not networking. |
| OAuth, cloud signing, NTLM, Kerberos | §38. Middleware or higher-level packages. |
| IDN / punycode | Non-ASCII hostnames are rejected (D-14); pre-encode instead. |
| An event-loop framework | §30. |
| Asynchronous requests before 1.0 | D-67. |

### 5. Positioning in the R Ecosystem

**Status:** Accepted.

zuhttp competes with `curl` at the transport layer and treats httr2 as the
ergonomic baseline for request composition. An httr2 backend is a hypothesis
that needs httr2's maintainers; nothing in the roadmap depends on it. What
zuhttp controls is being a good candidate: one request model, deterministic
merging, and a transport seam (§36). It MUST NOT mask an httr2 export (D-2).

#### 5.1 Relationship to the `zu*` family (D-54)

**Status:** Accepted 2026-09-25.

zuhttp imports one sibling, `zujson`, for JSON, and suggests `zuxml` and
`zuhtml` for `zu_resp_xml()` and `zu_resp_html()` (D-88). Compression is still
system zlib and pin digests still come from each TLS backend. `zucrypt` is the named route for a bundled TLS engine on
macOS if native TLS ever stops being enough (D-63, §13.2); taking it would be
zuhttp's first sibling dependency. The shared five-repository family table is in edition 1
§5.1 and changes only in all five repositories at once; its zuhttp licence
cell is stale since #52 closed.

### 6. Comparison with R curl

**Status:** Accepted.

`curl` is mature, broad, fast and battle-tested. zuhttp offers a smaller
scope, system trust on every platform, structured conditions, deadlines and
cancellation, pluggable transports and middleware, safe retries, built-in
observability, two-level mocking and explicit limits.

#### 6.1 Where `curl` is the better choice

HTTP/3, and HTTP/2 until 1.1 ships §65; NTLM, Kerberos or cloud signing;
libcurl's accumulated interoperability workarounds; any project that cannot accept a
single-maintainer dependency for security-critical code (§46.3, R-6); and
forked parallelism with HTTPS on macOS, where zuhttp raises `zu_fork_error`
(§26.4). A user who picks `curl` after reading this list has chosen well.

---

## Part 2 — Architecture

### 7. High-Level Architecture

**Status:** Built.

```text
R API: verbs, zu_request() |> ..., zu_client()        (§31)
  └─ policy merge, middleware, retry                   (§31.9, §31.13, §33)
      └─ transport: native | mock | cassette           (§36, §37)
          └─ init.c — the only file that includes R headers
              └─ engine: request → framing → body      (§17, §18, §27)
                  ├─ URI + redirects                   (§8.2, §19)
                  ├─ proxy + CONNECT                   (§20)
                  ├─ pool + PID guard                  (§26)
                  └─ zuh_stream vtable                  (§9)
                      ├─ TCP (poll, non-blocking)      (§8.5)
                      ├─ TLS engine │ trust evaluator  (§13)
                      └─ mock stream                   (§50.1)
```

Two properties carry the design: the engine and trust evaluator are separate
(§13.1), and the mock stream sits at the same seam as the real transports,
so the whole HTTP engine is testable with no network (§50.1). Decompression
sits between framing and the sink (§21, §27).

### 8. Component Selection

**Status:** Built.

| Component | Role | Size | Decision |
|---|---|---|---|
| picohttpparser | status line + header block | 0.8k raw | D-10 |
| uriparser subset | RFC 3986 parse / resolve / recompose | 7.0k raw, 3.9k code | D-11 |
| zlib | inflate | system | D-7 |
| TLS | engine + trust | system | §13 |
| nghttp2 `lib/` (W20) | HTTP/2 framing, streams, HPACK, flow control | 23.1k raw, 20.3k code | D-89, §65 |
| project-owned | everything else | 6.4k code | §51.3 |

#### 8.1 HTTP parser — picohttpparser (D-10)

picohttpparser splits the status line and header block and makes **no framing
decisions**. Every §18.1 rule lives in `zuh_framing.c` and every header is
re-validated by `zu_headers`, so anything §18.1 does not reject, nothing
does. The parser type never crosses `zuh_response.c`. It needs the whole header
block contiguous and re-scans from offset 0, so `max_header_bytes` (§40)
bounds both the allocation and the quadratic re-scan.

#### 8.2 URI parser

The uriparser 0.9.8 parse/resolve/recompose closure (eight `.c` files) plus
the policy layer in `zuh_uri.c`. Six of uriparser's eight CVEs are in the
excluded modules. Allocations route through `zuh_alloc`, so OOM injection
covers the parser. `src/zuh_uriparser.h` is the only includer of uriparser.

The policy layer rejects what RFC 3986 accepts but a client must not:
ports above 65535, empty DNS labels, IPvFuture hosts, non-HTTP schemes and
embedded NUL; it strips a root dot, drops fragments and moves userinfo out of
the URL (§20.4); a request URL that has userinfo is then refused (D-110). Supplied paths are preserved verbatim, never normalised.
`zu_query()` encodes values from UTF-8, space as `%20`, everything outside
`unreserved` percent-encoded. The boundary is the flat `zuh_uri` struct.

#### 8.3 Compression

System zlib (D-7); §21.

#### 8.4 DNS

**Status:** Partial — resolution is synchronous and ignores `timeout` and
Ctrl-C (D-30). On macOS, W13 makes it cancellable through Network.framework;
on Linux and Windows, W14 does (D-59).

`getaddrinfo()` with `AF_UNSPEC`. Until W14 this is the one phase outside
both the deadline and the interrupt guarantee, and it is documented as such in
`?zuhttp_tls`, on every `timeout` parameter and in the README.

**D-59 design.** A request resolves on a detached thread that owns a copy of
the host and port and never calls the R API. It writes the `addrinfo` result
into a heap block and signals a pipe (a socketpair or an event on Windows);
the request's poll loop waits on that pipe with the ordinary deadline and
interrupt checkpoints. On timeout or interrupt the request abandons the
lookup: the thread keeps running until the resolver returns, then frees its
own block. Abandoned lookups are capped at 8 in flight; beyond that a request
raises `zu_dns_error` immediately rather than spawning more. `getaddrinfo_a`
is not used because it is glibc-only; one mechanism on all three platforms.

#### 8.5 TCP

Non-blocking sockets throughout (POSIX sockets, Winsock), `poll()` /
`WSAPoll()`, so deadlines (§24) and interrupts (§25) are enforced by the loop
rather than the kernel.

### 9. Generic Stream Interface

**Status:** Built — `src/zuh_stream.h`. On macOS after W13, HTTPS streams are
dialled rather than wrapped (D-71); the vtable is the same.

The HTTP engine depends only on the `zuh_stream` vtable: `read`, `write`,
`close`, `destroy`, and `readable(timeout_ms)`, the non-consuming liveness
probe the pool needs (§26.2). Each call takes a `zuh_deadline` and a
`zuh_error *`. Implementations: plain TCP, TLS (which wraps another stream, so
the same engine serves a direct connection and a CONNECT tunnel), and the
mock. This is the most important boundary in the codebase.

### 10. Platform Abstraction

**Status:** Built.

Platform differences live in `zuh_platform.h`, `zuh_net.c`, `zuh_time.c` and one
`zu_tls_<backend>.c` per TLS stack selected by `configure`. Generic HTTP
logic contains no `#ifdef _WIN32`.

### 11. Source Tree

**Status:** Built.

```text
src/init.c                    R glue; the only file including R headers
src/zuh_{engine,request,response,framing,headers,body,sink,inflate}.c
src/zuh_{uri,redirect,proxy,pool,fork,net,time,trace,redact,error,alloc,buffer}.c
src/zuh_stream.{c,h}
src/zuh_h2.{c,h}              the HTTP/2 driver (§65.2)
src/zuh_tls.c                 backend-neutral policy (defaults, D-56 check)
src/zuh_tls_{openssl,nw,schannel}.c           one per backend
src/vendor/{picohttpparser,uriparser}/         D-10, D-11
src/vendor/nghttp2/                            D-89; src/zuh_h2.c drives it (§65.2)
inst/COPYRIGHTS, inst/licenses/                §49.2
ctest/  fuzz/  tools/                          not in the tarball
ctest/zuh_mock_stream.{c,h}                    the §50.1 mock stream, test-only
```

The mock stream lived in `src/` until W20 and was compiled into every
installed package though only ctest and the fuzz harnesses use it; it moved
to `ctest/` when the HTTP/2 driver brought project-owned C to the §51.3
budget (2026-11-04).

```text
```

The C core compiles without R headers; that is what makes `ctest/` and
`fuzz/` possible and it MUST stay true. Every symbol except `R_init_zuhttp` is
hidden (D-66): `$(C_VISIBILITY)` on Unix, `src/zuhttp-win.def` on Windows,
vendored code included; `test-abi.R` checks the shared object.

### 12. Recommended Architectural Decision

**Status:** Built.

A small R API over a small C engine, two vendored parsers, a stream
abstraction, and native TLS with native trust — competing on simplicity,
system trust, cancellation, structured errors, middleware, pluggable
transports, safe retries and observability, not on protocol breadth.

---

## Part 3 — TLS and Trust

### 13. TLS Architecture

**Status:** Built on three backends: Schannel, Network.framework (D-63, W13) and OpenSSL.

#### 13.1 Separate the protocol engine from trust evaluation

Two questions, answered separately (D-3): who speaks TLS, and who decides a
chain is trusted. Only the second must be native to deliver "system trust".

| Platform | Engine | Trust |
|---|---|---|
| Windows | Schannel | `CertGetCertificateChain` + `CertVerifyCertificateChainPolicy`, Windows store |
| macOS | Network.framework (D-63) | `SecTrustEvaluateWithError`, Keychain, from the verify block |
| Unix | system OpenSSL | OpenSSL default verify paths |

Every backend breaks the handshake at the server-authentication step, runs
the trust evaluator, and resumes: Network.framework through
`sec_protocol_options_set_verify_block`, on the connection's own queue. Each backend declares which `zu_tls()`
settings it honours (D-56, §14.7).

#### 13.2 macOS engine

**Status:** Built (W13): **Network.framework** (D-63), in `src/zuh_tls_nw.c`,
measured GO first in
[`spike/network-framework/FINDINGS.md`](../spike/network-framework/FINDINGS.md).
Secure Transport is removed, and with it the `--as-cran` pragma NOTE.

Secure Transport went for three reasons: it is deprecated (87 SDK
markers), it caps at TLS 1.2, and its deprecation costs an `--as-cran` NOTE.
Edition 1 rejected Network.framework (F-11) because it owns the socket, so
zuhttp could not run TLS over its own CONNECT tunnel. That was an API reading,
never a run. The 2026-09-26 probe answers the objection instead of refuting
it: for HTTPS, Network.framework no longer needs our socket.

| Measured | Result |
|---|---|
| Trust is decided by our `SecTrustEvaluateWithError`, via `sec_protocol_options_set_verify_block` | yes — an empty anchors-only set rejects a host the system trusts (F-13) |
| TLS 1.3 | yes (F-14) |
| Completions bridged to the §25.1 poll loop through a pipe | yes (F-15) |
| `nw_connection_cancel()` to the cancelled state | 0.4 ms, DNS included (F-16) |
| HTTPS through an HTTP CONNECT proxy | yes, `nw_proxy_config_create_http_connect`, **macOS 14+** (F-17) |
| Warning-free at deployment target 11.0 under `-Werror -Wunguarded-availability` | yes; no deprecated API, so no NOTE (F-18) |
| Fork after use | child killed (SIGILL): the §26.4 hazard as before (F-19) |
| `proxy = FALSE` strictly direct | not guaranteed: `prefer_no_proxy` is a preference (F-20) |

**Consequences for the design.**

- **The §9 seam moves on macOS (D-71).** An HTTPS stream is *dialled* by the
  backend (`zu_tls_dial(host, port, proxy, cfg, deadline)`); it is no longer
  *wrapped* around a TCP stream and CONNECT tunnel the engine opened. The
  engine asks the backend (`ZU_TLS_CAP_DIALS`) and skips its own TCP and
  CONNECT for `https://` when it can. Plain `http://`, and every other
  platform, is unchanged. Above the stream, including framing, the pool,
  redirects and sinks, nothing changes.
- **Proxied HTTPS needs macOS 14.** zuhttp still decides per hop *whether* to
  proxy (§20.1–§20.2) and passes the chosen proxy, with Basic credentials,
  into the connection. On macOS 11–13 a proxied HTTPS hop raises
  `zu_proxy_error` saying it needs macOS 14. Direct HTTPS and all HTTP work on
  every macOS that R supports. The three functions this takes are looked up
  with `dlsym()`, so the macOS that runs zuhttp decides, not the SDK that built
  it (D-115). If one is missing, or Network.framework returns no proxy object,
  the hop is refused before anything is sent.
- **DNS becomes cancellable on macOS for free** (F-16). D-59's helper thread
  is for Linux and Windows only.
- **Trust code carries over.** `ca_file`, `ca_extra`, revocation and pinning
  (the leaf from `SecTrustGetCertificateAtIndex`, D-60) run in the verify
  block against the same `SecTrustRef` API as today.
- **How W13 settled what the spike left open:**
  - per-phase timings and the §35.3 dns, connect and tls events come from
    `nw_connection_access_establishment_report()`, laid out after the fact
    with `zuh_trace_add_at()` at the moments the report gives;
  - pool liveness without a descriptor: the backend keeps one receive
    outstanding while a connection lives, so data, a close or a failure on an
    idle connection is what `readable()` reports (§26.2);
  - the stream's completions, including the verify block, run on one serial
    queue per connection; each writes one byte to a pipe that the caller's
    poll loop watches, and the shared state is reference-counted because a
    completion can outlive the stream;
  - F-20 is documented, not closed (scope cut 5): with `proxy = FALSE` the
    backend sets `nw_parameters_set_prefer_no_proxy`, a preference a system
    proxy may override, and `?zuhttp_tls` says so;
  - Network.framework sends proxy credentials after a 407 challenge rather
    than up front, and does not report a refusing proxy's HTTP status: a 407
    is still `zu_proxy_auth_error` (`EAUTH`), any other refusal is
    `zu_proxy_error` without the status (§20.3).

**The later option: `zucrypt`.** If a portable engine is ever needed on
macOS, for example because a proxied-HTTPS user cannot move to macOS 14, it
is built on `zucrypt`'s cryptography with trust still from `SecTrust`. That
would be zuhttp's first dependency on a sibling, so it amends D-54 and §56
constraint 2 when taken. It is not planned before 1.0. Vendoring a private
Mbed TLS copy and static OpenSSL (4.64 MB) are both rejected (Appendix A).

##### 13.2.1 Trust evaluation is not fork-safe

Security.framework's XPC connection to `trustd` does not survive `fork()`:
a child that evaluates trust after its parent did is killed by SIGSEGV
(S0 F-5). Network.framework is no better: a child that connects after the
parent did dies with SIGILL, because libdispatch refuses to run after
`fork()` (F-19). The PID guard (§26.4) turns both into `zu_fork_error`. Under
Network.framework it must fire before *any* Network.framework call, not only
before trust evaluation.

#### 13.3 TLS is hidden behind the stream interface

The HTTP layer never knows whether a stream is TCP, TLS, a tunnel or a mock
(§9). `zuh_tls_connect()` wraps an inner stream; on failure the inner stream is
left to the caller, so a failed handshake never double-frees a socket.

`zuh_tls_config.alpn` is a comma-separated list of protocols in preference
order (`h2,http/1.1` by default, D-90), and the engine reads the negotiated
protocol from `zuh_tls_info.alpn` to choose between the HTTP/1.1 path and
the §65.2 session. The HTTP layer still never sees the
TLS object; it sees a stream and a protocol name.

#### 13.4 Windows / Schannel

**Status:** Partial — TLS 1.2; custom CAs (W8), pinning (W9) and TLS 1.3
(W15) open.

SSPI for the protocol with `SCH_CRED_MANUAL_CRED_VALIDATION`, so trust is
evaluated by the §13.1 evaluator against the Windows store. Schannel is
required, not preferred: OpenSSL on Windows has no trust anchors (measured in
the §63.2 slice). ~590 lines as written, against edition 1's 1,500–2,500
estimate.

**TLS 1.3 (D-64).** It needs `SCH_CREDENTIALS` / `TLS_PARAMETERS`, which
Rtools' mingw-w64 headers do not declare (R-3, §47.4). A local declaration
ships only when a CI job on a Windows runner compiles one probe twice — with
MSVC and the Windows SDK, and with mingw and the local declaration — prints
`sizeof` and every `offsetof`, and fails on any difference. With the check in
place, the backend uses `SCH_CREDENTIALS` on Windows 10 1809+ and falls back
to `SCHANNEL_CRED` below it. Without it, Windows is TLS 1.2 and the README
says so.

#### 13.5 Unix/Linux

System OpenSSL ≥ 1.1.1: default verify paths, `X509_VERIFY_PARAM_set1_host`
for hostnames (never hand-rolled), SNI, TLS 1.2+. LibreSSL is best effort.

### 14. Certificate Trust Model

**Status:** Partial — see §14.3, §14.4, §14.5.

#### 14.1 Defaults

`verify_peer` and `verify_hostname` are on and `trust = "system"`. zuhttp MUST
NOT default to disabling verification. `verify = FALSE` is a merged policy
argument (§31.9, D-49), not a `zu_tls()` field, and it must be `TRUE` or
`FALSE`: `NA` or `"yes"` is refused, never read as "off" (as are `check` and
`decode`). `zu_tls()` carries `ca_file`,
`ca_extra`, `pins`, `revocation` and `min_version`, and after W10 `crl_file`.

#### 14.2 Custom CA semantics

`ca_file` **replaces** the system trust store; `ca_extra` **adds** to it
(D-12). They are two arguments and never one overloaded `ca =`, and each help
text says "replaces" or "adds to" in its first sentence. With both, `ca_extra`
adds to the `ca_file` store, and the system store stays out: on OpenSSL a
second load into the chosen store, on macOS one anchor set built from both
files with system anchors disabled. macOS once dropped `ca_extra` whenever
`ca_file` was set, which D-56 forbids — a setting is honoured or refused,
never silently ignored.

#### 14.3 Custom CAs and native trust stores

| Backend | `ca_file` (replace) | `ca_extra` (add) |
|---|---|---|
| OpenSSL | `SSL_CTX_load_verify_locations` on a fresh store | the same call on the default store |
| macOS | `SecTrustSetAnchorCertificates` + `…AnchorCertificatesOnly(true)` | the same with `false` |
| Windows | **refused today (#5); W8 implements D-61** | **refused today; W8** |

**D-61, the Windows design.** Both modes load the PEM file into a
`CERT_STORE_PROV_MEMORY` store; a certificate that does not parse raises
`zu_tls_error` naming the file.

- `ca_file`: a chain engine built with `CERT_CHAIN_ENGINE_CONFIG.hExclusiveRoot`
  set to the memory store, so only its roots anchor a chain.
- `ca_extra`: evaluate with the default engine first. If — and only if — the
  result is `CERT_TRUST_IS_UNTRUSTED_ROOT` or `CERT_E_UNTRUSTEDROOT`, evaluate
  again with an exclusive-root engine over the extra store and accept if that
  chain is trusted. Any other failure (expiry, name, revocation) is final.
  `hAdditionalStore` alone is not enough: it supplies intermediates, not
  anchors.
- The engine is built per connection and freed with it; building one is
  cheap next to the handshake, and caching it would put the CA file's
  contents in the §26.1 key twice.

Every mode is tested with the same locally generated CA supplied both ways:
`ca_extra` and a public host still validates; `ca_file` and it is rejected.

#### 14.4 Certificate pinning

**Status:** Partial — OpenSSL only; macOS and Windows refuse (#4, #12) until
W9 lands D-60.

`zu_tls(pins = "sha256//<base64>")`. The pin is SHA-256 over the leaf's DER
`SubjectPublicKeyInfo`, checked **in addition to** chain and hostname
verification, never instead of them. A mismatch is `zu_tls_pin_error`; a
backend that cannot pin raises `zu_tls_unsupported_error` before connecting
(D-56). The two MUST stay distinct classes.

**D-60 design.** `zu_spki_locate(der, len, &off, &n)` walks exactly
`Certificate → TBSCertificate → [0] version? → serialNumber → signature →
issuer → validity → subject → subjectPublicKeyInfo` and returns the SPKI's
full TLV. It accepts DER only: definite lengths, no length above the buffer,
at most four length octets, and each element's tag checked. It is ~120 lines,
allocates nothing, and is fuzz target 11 with a corpus of real leaf
certificates plus truncations at every boundary. Input comes from
`SecCertificateCopyData()` on macOS and `CERT_CONTEXT.pbCertEncoded` on
Windows; the digest from CommonCrypto (`CC_SHA256`) and CNG (`BCrypt*`) respectively. The
OpenSSL backend keeps `i2d_X509_PUBKEY`, and a ctest asserts the walker and
OpenSSL agree on a corpus of certificates.

#### 14.5 Revocation

**Status:** Partial — zuhttp asks for no check by default (D-31); opt-in works
on macOS and Windows; OpenSSL refuses (D-56).

Off by default for two measured reasons (S0 F-4): it costs 7–15× in trust
evaluation, and the fetch runs inside the platform evaluator where zuhttp can
neither deadline nor cancel it. `zu_info()` reports the effective policy.

**D-62.** Revocation checking is whatever the platform's evaluator does when
asked; zuhttp never fetches OCSP or CRLs itself and offers no soft-fail mode.
Soft-fail passes whenever the responder is unreachable, which is exactly when
an attacker who can block it wants it to pass. On OpenSSL, which has no
source of its own, `revocation = TRUE` is refused unless the caller supplies
CRLs with `zu_tls(crl_file = )` — the enterprise case, where an internal PKI
publishes CRLs — and then `X509_V_FLAG_CRL_CHECK | CRL_CHECK_ALL` applies
against them. OCSP stapling is not pursued: the largest public CA retired OCSP
in 2025, so stapling would check less every year.

Measured caveat, macOS: under `revocation = TRUE` a valid certificate from a
CA that no longer answers revocation queries is rejected. And off is not off
there, and not deterministically: on 2026-10-29 `SecTrustEvaluateWithError`
rejected revoked.badssl.com with no revocation policy set on macOS 15.7.9 and
on one CI run, under Secure Transport and Network.framework alike, and
accepted it on the next. The system consults Apple's own revocation data when
it has it. zuhttp adds nothing and cannot remove it; `test-certs.R` accepts
either outcome on macOS and only a certificate error as the failure. Windows behaviour
(`CERT_CHAIN_REVOCATION_CHECK_CHAIN_EXCLUDE_ROOT`) is unmeasured; W10 measures
it with a locally generated revoked certificate and CRL.

#### 14.6 Diagnosable failures

Separate classes for: expired or not-yet-valid, hostname mismatch, untrusted
issuer, revoked (where the platform reports it), handshake failure, pin
mismatch, and unsupported setting (§34.1). A message that is only a backend
code fails §61.9.

#### 14.7 Backend capabilities (D-56)

**Status:** Built 2026-09-25.

Each backend exports `zuh_tls_backend_caps()`, a mask over `pins`, `tls13`,
`ca_file`, `ca_extra` and `revocation`. `zuh_tls_config_check()` in `zuh_tls.c`
applies it — from the R request path before DNS, and again first thing in
`zuh_tls_connect()` — raising `zu_tls_unsupported_error` with the setting and
the backend named. `zu_info()$tls_capabilities` reports the mask. Tests read it
through `skip_unless_tls_supports()`; no R code keeps a table of backends.

| Setting | OpenSSL | macOS | Windows |
|---|---|---|---|
| `pins` | yes | W9 | W9 |
| `tls13` | yes | W13 (Network.framework) | W15 |
| `ca_file`, `ca_extra` | yes | yes | W8 |
| `revocation` | with `crl_file` (W10) | yes | yes |

### 15. Native TLS Backend Interface

**Status:** Built — `src/zuh_tls.h`.

`zuh_tls_connect(out, inner, hostname, cfg, deadline, err)` wraps an inner
stream and returns a TLS stream; `zuh_tls_get_info()` reports protocol, cipher
and trust backend (§35.2); `zuh_tls_backend_name()`, `zuh_tls_available()` and
`zuh_tls_backend_caps()` describe the build. Backends normalise their retry
states to would-block, closed and fatal before anything above them sees one.

**Status of the ALPN fields:** Built (W20). `zuh_tls_config.alpn` is a
comma-separated preference list (`"h2,http/1.1"`), which the engine sets from
the client's http2 mode; `zuh_tls_alpn_wire()` turns it into RFC 7301's wire
form for OpenSSL and Schannel, and Network.framework takes the names one by
one. `zuh_tls_info.alpn[16]` is the protocol the server selected, or `""` when
none was. A string rather than the array this section first planned, because
the pool key (§26.1) already compares `alpn` as a string.

Every backend reports `ZUH_TLS_CAP_ALPN` in its capability mask. It is a
transport capability, not a `zu_tls()` setting, so `zu_info()$tls_capabilities`
does not list it; `zu_info()$http` reports `"HTTP/2"`. With no backend lacking
it, an `http2 = "required"` request that does not end on `h2` fails as §65.1
says, before a byte of the request, rather than by a capability refusal.

### 16. Native System Configuration

**Status:** Partial — trust is native everywhere; proxies come from the
environment only.

System proxy settings (WinHTTP, SystemConfiguration) are not read (§59);
environment variables and explicit arguments are.

---

## Part 4 — HTTP Semantics

### 17. HTTP Request Construction

**Status:** Built — `src/zuh_request.c`.

The builder writes the request line (origin-form, or absolute-form to an HTTP
proxy), `Host`, headers, and `Content-Length` into a checked buffer with
overflow-safe integer formatting. That buffer is the header block and is
capped at 64 KiB; exceeding it raises `zu_overflow_error` before a byte is
sent. The body is not part of the cap: it goes in the same write when it fits
beside the headers, and in a second write under the same deadline otherwise.

#### 17.1 Header injection

Header names MUST be RFC 7230 tokens; values MUST NOT contain CR, LF or NUL.
Violations raise `zu_http_parse_error` naming the header, never its value;
nothing is silently stripped. A request header has no length limit of its own
beyond the 64 KiB block (D-85). The same rules apply to values
zuhttp derives from user input — the request target, `Host`, proxy
credentials.

#### 17.2 Default headers

`Host` (from the URI, never user-settable to a conflicting value),
`User-Agent: zuhttp/<version>`, `Accept: */*`, `Accept-Encoding: gzip` (§21.2),
`Connection: keep-alive` (`close` without a pool). Each is overridable. The
version comes from `DESCRIPTION`: the native transport passes
`zuhttp/<version>`, and the C core, which holds no version, sends a bare
`zuhttp` when called without one.

#### 17.3 `Expect: 100-continue`

Never sent automatically. Informational `1xx` responses are skipped.

#### 17.4 Framing headers (D-78)

`Content-Length` and `Transfer-Encoding` describe the body, so the body
decides them. zuhttp sends a body with `Content-Length` and never chunks one,
so a caller `Transfer-Encoding` raises `zu_http_parse_error` before
connecting, as does a caller `Content-Length` that disagrees with the body.
One that agrees is accepted and not sent: the engine emits the framing of each
hop's own body, which after a 303 is no body at all (RFC 9112 §6.2 forbids the
two together; a wrong length puts the connection out of step with the server).

No body is still a framing question for the methods that define a meaning for
content: a bodiless `POST`, `PUT` or `PATCH` sends `Content-Length: 0` over
HTTP/1.1 (D-100; RFC 9110 §8.6), the other methods send nothing, and HTTP/2
needs neither. A streamed body (D-95) has no length to agree with, so a
caller `Content-Length` on one is refused with a message that says so.

The request line carries the URL at whatever length the parser accepted
(64 KiB; a host name is at most 253 characters, `zu_url_error` past that):
no buffer after the parser bounds it again, and none reports its bound as
"out of memory" (review #174, #197).

### 18. Response Parsing and Body Framing

**Status:** Built — `src/zuh_framing.c`, the primary fuzz target.

Handles the status line, repeated `1xx`, headers, `Content-Length`, chunked,
close-delimited bodies, HEAD, and body-less `204`/`304`.

#### 18.1 Framing precedence and smuggling defenses

Strict, not permissive (D-15):

| Condition | Behaviour |
|---|---|
| `Transfer-Encoding` present, final coding `chunked` | chunked; ignore `Content-Length` |
| `Transfer-Encoding` present, final coding not `chunked` | reject |
| both `Transfer-Encoding` and `Content-Length` | reject |
| more than one `Content-Length`, equal or not | reject |
| `Content-Length` not plain decimal or overflowing `uint64` | reject |
| chunk size invalid hex or overflowing (no per-chunk size cap: `max_body` bounds the decoded total, #223) | reject |
| chunk framing above 80% of the bytes once it passes 100 KB (picohttpparser's guard against framing-overhead floods; found by fuzz_body's framing differential, #227) | reject |
| neither header, body possible | read to close; not poolable |
| `Transfer-Encoding` in an HTTP/1.0 response | faulty framing (RFC 9112 §6.1): read, then closed, never pooled, `keep-alive` or not; found by fuzz_response's framing model (#268) |
| `obs-fold` | reject |
| malformed status line, status not three digits | reject |

Rejections raise `zu_http_parse_error`, and the connection is closed, never
pooled (§26.3).

Three rows are stricter than RFC 9112 asks, and `test-h11.R` (#240) holds
them as the expected differences from h11: an `obs-fold`, which §5.2 has a
user agent replace with SP; and an equal `Content-Length` repeated as two
fields or as a list, which RFC 9110 §8.6 lets a recipient collapse. h11 is
the stricter on BWS before a chunk extension's `;`, which RFC 9112 §7.1.1
allows and zuhttp accepts.

#### 18.2 Chunked trailers

**Status:** Built (W21, 2026-11-04).

Trailers are never merged into the response headers. They are kept and
exposed by `zu_resp_trailers()` (D-91, §65.3), for chunked HTTP/1.1 and
HTTP/2 alike, under the same §40 limits that bound the header block: the
chunked decoder stops after the last chunk, and the trailer section is
parsed as a header block of its own.

#### 18.3 Duplicate response headers

Order and repetition are preserved. `zu_resp_header(res, name)` is
case-insensitive and returns a character vector — length 0 absent, more than
1 repeated — and never comma-joins (D-16). A value is marked UTF-8 when it is
valid UTF-8 and Latin-1 otherwise (D-84).

#### 18.4 Header limits

Every §40 header limit is enforced before bytes reach the parser, as the
buffer grows: the parser is shown at most `max_header_bytes` of a head or
trailer section, and a block still incomplete at that size is refused
(D-101).

### 19. Redirect Handling

**Status:** Built — `src/zuh_redirect.c`.

#### 19.1 Method and body rewriting (D-17)

| Status | Method | Body |
|---|---|---|
| 301, 302 | POST → GET; others unchanged | dropped when rewritten |
| 303 | any → GET (HEAD stays HEAD) | always dropped |
| 307, 308 | never rewritten | preserved; must be rewindable (§28.2), else `zu_redirect_error` |

#### 19.2 Header stripping

On any change of scheme, host or port, strip every header §42.1 calls secret:
`Authorization`, `Proxy-Authorization`, `Cookie`, `Set-Cookie`, `X-Api-Key`,
`X-Auth-Token`, the cloud object stores' (D-112) and any name configured with
`zu_redact_headers()` (D-79). The list is the redactor's, in `zuh_redact.c`; the redirect module has none of its
own. The decision is permanent for the chain.

#### 19.3 Downgrade policy

HTTPS → HTTP is refused with `zu_redirect_error` by default.

#### 19.4 Limits applied across the chain

`redirects` (**default 10**, D-68) raises `zu_too_many_redirects` when a
chain would exceed it (`redirects = 0` returns the 3xx itself); the `total` deadline and `max_body` span the whole
chain; a repeated (method, URL) pair is a loop and raises `zu_redirect_error`
at once, before the repeat is requested (`zuh_redirect_trail`, owned per
request by `zuh_engine_perform()`).

#### 19.5 Interaction with sinks

Redirect bodies never reach the caller's sink. They are drained, without
decoding, up to `max_redirect_body` (64 KiB); a body beyond it, or one cut
short, closes the connection instead, and the redirect is followed on a new
one (D-77). Decoding a body that is thrown away could only fail a request whose
`Location` is valid.

#### 19.6 Resolving the `Location` header

Resolved against the URL of the request that produced it, RFC 3986 §5.2.2
strict, from a byte range (not a C string), with the base rebuilt without
userinfo. The result passes the full §8.2 policy layer.

### 20. Proxy Support

**Status:** Built — `src/zuh_proxy.c`.

#### 20.1 Environment variables

| Variable | Read | Note |
|---|---|---|
| `http_proxy` | lowercase only | `HTTP_PROXY` is ignored (httpoxy) |
| `https_proxy`, `HTTPS_PROXY` | both | |
| `all_proxy`, `ALL_PROXY` | both | fallback for both schemes |
| `no_proxy`, `NO_PROXY` | both | |

An explicit `proxy =` wins; `proxy = FALSE` disables proxying (D-48), and
`NULL` means "the package default", which is "consult the environment".

#### 20.2 `NO_PROXY` matching

Comma-separated; `*` matches everything; a leading dot is ignored, and so is
a root dot, as it is on the host (§8.2); matching is on label boundaries,
case-insensitive; an entry may carry a port, and an IPv6 entry is written in
brackets to do so (`[::1]:8080`, brackets optional without one); an IP
literal on either side matches exactly, never as a suffix; CIDR is not
supported. libcurl differs on brackets, ports and CIDR, and agrees on the
rest (`test-proxy.R`, #244).

#### 20.3 Request forms

HTTP through a proxy uses absolute-form. HTTPS tunnels with CONNECT, parsed
with §18 strictness; a non-2xx is `zu_proxy_error` carrying the proxy's
status. Nothing may follow the CONNECT response header block. The proxy is
resolved per hop, so a redirect across a `NO_PROXY` boundary goes the right
way.

On macOS the CONNECT for HTTPS is Network.framework's
(`nw_proxy_config_create_http_connect`, macOS 14+, looked up at run time;
D-71, D-115). zuhttp still decides whether a hop is proxied and which proxy to
use. On macOS 11–13 a proxied HTTPS hop raises `zu_proxy_error` naming the
version. Two things differ from the other backends: a refusal other than 407
carries no proxy status, which Network.framework does not report; and with
`proxy = FALSE` the request may still use a *system* proxy when a direct
connection fails (F-20), documented in `?zuhttp_tls` rather than closed.

#### 20.4 Credentials

None or Basic. `Proxy-Authorization` goes only to the proxy — on the CONNECT
for HTTPS — never to an origin, never across a redirect. Credentials in a
proxy URL are moved out of it at parse time and redacted everywhere (§42).
Pooled tunnels are keyed on proxy identity including credentials (§26.1).

### 21. Content Encoding

**Status:** Partial — the ratio limit is off (D-69, W6).

#### 21.1 zlib, not miniz

System zlib (D-7). `gzip` is decoded with `inflateInit2(15 + 16)`, which
accepts the gzip wrapper only — a zlib stream labelled `gzip` is refused as
malformed (measured 2026-09-26; edition 1 said `15 + 32`, auto-detect).
`ZUHTTP_NO_COMPRESSION` removes the module. Brotli and zstd are §59.

#### 21.2 `Accept-Encoding` policy

`gzip` is sent by default and decoded transparently (D-8); `zu_resp_raw()`
returns decoded bytes (D-9); `decode = FALSE` keeps the wire bytes and the
`Content-Encoding` header. `zu_resp_timings()` reports wire and decoded sizes.

#### 21.3 `deflate`

zlib-wrapped first, raw DEFLATE on a header error.

#### 21.4 Decompression limits

Enforced during inflation, not after: `max_body` caps decoded output
(16 MiB by default), and `max_decompression_ratio` caps output ÷ the input
inflate has consumed so far, once 32 input bytes have been consumed (D-105): 1000 (D-69, `ZUH_MAX_DECOMPRESSION_RATIO`),
just under deflate's ceiling of about 1030:1. Either raises
`zu_body_limit_error`, naming the cap that was binding, and closes the
connection. The absolute cap bounds a bomb in megabytes; the ratio makes it
fail after kilobytes. `Transfer-Encoding: gzip` is rejected (§18.1). A stacked
encoding is refused rather than half-decoded: a `gzip, br` value and two
`Content-Encoding` fields alike raise `zu_body_decode_error` (#211).

#### 21.5 Completeness (D-76)

A body is decoded only if it exists: a bodyless response (HEAD, 204, 304)
keeps its `Content-Encoding` and `Content-Length`, which describe the
representation rather than bytes that follow (RFC 9112 §6.3). A body that
exists succeeds only when its compressed stream ends: each framing mode asks
the decoder at the end, and a stream cut short — a missing gzip trailer, a
body truncated inside its deflate data — is `zu_body_decode_error`, which
discards a download rather than committing it. A gzip body may be several
members, decoded in turn; anything after a deflate stream, or after a gzip
member that is not another member, is malformed. The byte limits of §21.4 are
not an integrity check and were never meant as one.

### 22. Cookies

**Status:** Accepted scope. No cookie jar. `Cookie` may be sent manually;
`Set-Cookie` is exposed as a vector (§18.3).

### 23. Multipart

**Status:** Out of scope. If ever added, a body encoder above the core.

---

## Part 5 — Runtime Model

### 24. Timeout Model

**Status:** Partial — `total` only; W7 implements D-57 and D-58, after W4
lands the tests it is built against.

#### 24.1 Definitions (D-57)

| Phase | Bounds | Kind | Condition `phase` |
|---|---|---|---|
| `connect` | TCP connect and TLS handshake of one hop, including CONNECT through a proxy | elapsed, per hop | `"connect"` |
| `read` | time with no byte received — waiting for the first byte and between body bytes | inactivity | `"read"` |
| `write` | time with no byte sent | inactivity | `"write"` |
| `total` | the whole `zu_perform()` call: every hop, every retry, every backoff | elapsed | `"total"` |

`read` and `write` reset on every byte, so a slow 100 MB download that keeps
moving never trips them. DNS is inside `connect` once W14 makes it
interruptible; until then it is bounded by nothing.

`tls` is folded into `connect`, as in HTTPX: a user asks "how long may
establishing the connection take", and a separate handshake budget adds a
knob without adding an answer. `pool` is dropped: a synchronous,
single-threaded client never waits for a pooled connection — acquisition
either finds one or opens one.

API: `timeout =` on the verbs, the client and `zu_req_timeout()` takes a
number (seconds of `total`) or `zu_timeout(total, connect, read, write)`.
`zu_req_timeout(req, total, connect, read, write)` sets any subset.

#### 24.2 Composition

`effective_deadline(phase) = min(now + phase_timeout, request_deadline)`,
where `request_deadline` is fixed from `total` when the call begins. Whichever
fires first names the phase in `zu_timeout_error$phase`.

#### 24.3 Scope of `total` across retries and redirects (D-18)

`total` spans every hop and every attempt and is never reset. `zu_retry(
attempt_timeout = )` bounds each attempt within it. The retry layer checks the
remaining budget before sleeping and fails rather than sleep past it.

Each attempt is handed its share of the budget, `min(total remaining,
attempt_timeout)`, as the request's `attempt_budget` field. The transport
spends that; `resolved$timeout` stays the §31.9 merge, so the resolved policy
is a pure function of the request and the client and never of the clock. A
transport driven outside the retry loop finds no `attempt_budget` and spends
`resolved$timeout`.

#### 24.4 Clocks

Monotonic only. A platform with no monotonic clock fails to **build**; the
suite asserts the clock advances, and `tools/check-feature-macros` guards the
feature-macro class of bug that once made `zuh_now_ms()` return 0 on Linux.

#### 24.5 Defaults (D-58)

`total = 30` s, `connect = 10` s, `read` and `write` unset. No timeout is
infinite by default; `timeout = Inf` is explicit. The `connect` default exists
so that a black-holed host fails with a phase that says so, leaving budget for
a retry.

### 25. R Cancellation and Interrupts

**Status:** Partial — the unwind is built; the 200 ms bound is unmeasured
(#7, W11); DNS is outside it until W14.

#### 25.1 Model

Non-blocking sockets; poll in slices of at most 100 ms; between slices return
to an R-safe checkpoint and call `R_CheckUserInterrupt()`; unwind cleanly. No
native call blocks indefinitely and no thread other than R's calls the R API.
Measured: the checkpoint fires every ~100 ms over a 10 s request.

#### 25.2 The longjmp problem (D-21)

`R_CheckUserInterrupt()` and any R error raised from a callback longjmp past C
frames. All native state is owned through external pointers with finalizers,
and the request loop runs under `R_UnwindProtect()` so resources are released
at the unwind rather than at the next GC.

The poll-tick checkpoint never lets `R_CheckUserInterrupt()` longjmp through
the engine: it runs under `R_tryCatch` on `interrupt` and `error`, keeps the
condition, and the engine unwinds through its own error paths. A user
interrupt then becomes `zu_interrupted_error` (measured: ~10 ms after SIGINT
on Rscript); anything else — `setTimeLimit()`, `R.utils::withTimeout()` — is
re-raised as itself (D-74).

#### 25.3 Connection state after cancellation

An interrupted connection is closed, never pooled.

#### 25.4 Platform notes

GUI front-ends (Rgui, RStudio) may need `R_ProcessEvents()` for Ctrl-C to be
delivered; W11 measures all three front-ends. **DNS is not interruptible until
W14 (D-30 → D-59).** The limitation is in user-facing help.

#### 25.5 Explicit cancellation

**Status:** Built (W21, 2026-11-04).

`zu_resp_abort(res)` is the explicit cancellation of an open streaming
response (D-93, §65.5), from 0.1.0 (D-96). It runs at the
§25.1 checkpoint and over HTTP/2 resets one stream rather than closing the
connection.

### 26. Connection Pool

**Status:** Built — `src/zuh_pool.c`, `src/zuh_fork.c`.

#### 26.1 Pool key

Two requests share a connection only if all of these match, compared by
value: scheme, host as written, port, proxy identity including credentials,
the whole TLS configuration (verify flags, CA source, `ca_extra`, pins,
minimum version, revocation, ALPN), and the owning PID. A coarse key is a
security bug: without the TLS fields a pinned request is served over an
unpinned connection and the pin is never checked (asserted in `test-tls.R`).
The proxy identity is encoded field by field, each as its length and its
bytes, never truncated: a fixed-size rendering once let two proxies with long
credentials share a key, and a delimiter-joined one lets decoded credentials
containing `:` or `@` do the same.

#### 26.2 Policy

Keep-alive honouring `Connection: close`; global idle maximum, per-host
maximum, idle timeout; defaults `zu_pool(max_idle = 16, max_per_host = 4,
idle_timeout = 30)`. On by default (D-37); counters via `zu_pool_stats()`
(D-38). A pooled socket that is readable before a request is written is
stale and discarded; the probe never consumes a byte, and "unknown" is not
"safe". A dialled macOS stream has no descriptor to probe (D-71): it answers
"unknown", and the connection's state handler plus the idle timeout decide.

For an HTTP/2 connection the readability probe is replaced by a keepalive
PING after W21 (D-94, §65.6): an idle h2 connection is readable whenever the
server sends a SETTINGS, PING or GOAWAY frame, so readability does not mean
stale there, and silence does not mean alive.

#### 26.3 When a connection must NOT be reused

Body not fully consumed; cancelled or timed out; any §18.1 rejection;
close-delimited framing; `Connection: close` from either side; a redirect body
over `max_redirect_body`; any TLS error, including an unsupported-setting
refusal; **any byte received past the response's framing** (D-73). When in
doubt, close. A hop the engine gives up on before the response, a refused
tunnel, a failed handshake, a write the peer closed under, closes its
connection before freeing it, so every connection the engine opens is
closed exactly once, which the mock stream counts (review #187).

#### 26.4 Fork safety

Two hazards, one mechanism (`zu_fork.{h,c}`):

1. **Inherited connections.** Every pool records its creator's PID and checks
   it on every acquire, release, clear and free (#265). On mismatch, inherited connections
   are dropped without a TLS shutdown (which would write into the parent's
   session) and the pool is re-initialised. A connection checked out into a
   streamed response (§65.4) is not in any pool, so the open body records its
   creator's PID too: in a child, a read raises `zu_fork_error`, an abort does
   nothing, and the finalizer frees the child's copy without a close (#209).
2. **The trust evaluator (macOS).** On a PID mismatch after the parent used
   Security.framework, trust evaluation is refused with `zu_fork_error`
   instead of a SIGSEGV (D-32). Forked HTTPS does not work on macOS; PSOCK
   clusters and `multisession` do, because they exec.

`tools/ci-fork-guard.R` runs the second hazard in CI and fails on a skip as
well as a failure. The first is tested on live connections as well as mock
streams (#249): `ctest/tls_eof/fork.sh` holds a pulled body and an idle
pooled connection to a scripted TLS server, forks, has the child free both,
and reads from the server's log that neither connection received anything
from the child, over OpenSSL (`tls-eof`, `tls-eof-asan`) and
Network.framework (`tls-fork-nw`, `tls-fork-nw-asan`); `ctest/test_h2.c`
does the same for two HTTP/2 sessions. OpenSSL's drop is silent because
`tls_destroy()`'s `SSL_shutdown()` writes its close_notify into a memory BIO
that nothing flushes; a backend whose destroy writes is caught by that log.
Windows has no `fork()`, so Schannel has no counterpart.

#### 26.5 Serialization and session lifetime (D-23, D-36)

A client's value holds only pool **configuration**; the live pool hangs off an
attribute environment. A pointer that did not survive `readRDS()` is detected
by tag plus NULL address and rebuilt lazily. `zu_client_update()` copies share
the parent's pool, which the §26.1 key makes safe — unless the copy changes
`pool`, in which case it gets a pool of its own (D-75): a pool built to one
configuration cannot serve a client asking for another, and a shared slot
would rebuild it on every switch between the two.

### 27. Streaming Model

**Status:** Built — `src/zuh_sink.c`, `src/zuh_body.c`.

One sink contract — write, finish, abort, destroy — for memory, file, discard
and callback. No whole-body allocation outside the memory sink: 100 MiB to a
file or discard grows peak RSS by 0 KiB (measured, with a memory-sink control
at ~100 MB).

#### 27.1 Sinks and limits

`max_body` applies to every sink. A file sink writes beside its destination
and renames on success, so failure never leaves a truncated file and an
existing destination is replaced only at the rename (D-53): `rename()` over
it on POSIX, `MoveFileEx(MOVEFILE_REPLACE_EXISTING)` on Windows, never a
delete first, so a failed commit keeps the last good file. The temporary name
is predictable, so the file is created exclusively (`O_EXCL`) and a taken
name — a stale file, another download to the same path, a planted symlink —
moves on to the next rather than being truncated or written through (D-80). A non-2xx
response still writes; `check` runs after the sink commits. `path` and
`callback` are mutually exclusive, and a committed path is `zu_resp_path()`.

#### 27.2 Calling back into R

Main thread only; everything reachable is protected; returning `FALSE` stops
the transfer cleanly and makes the connection unpoolable.

#### 27.3 Callback errors and the longjmp hazard (D-47)

Callbacks — the body callback and the §65.7 request body function — run
under `R_UnwindProtect()` (D-99). Its cleanup longjmps back to the C frame
that made the call, so any non-local exit stops there: an error, an
interrupt, a warning or message caught by an exiting handler the caller
established, a restart, `return()` from a closure. The native loop then
unwinds normally and releases the connection, which is never pooled, and
the `.Call` resumes the jump with `R_ContinueUnwind()`: the caller sees
exactly what R would have done with no zuhttp in between, their condition
unwrapped, at their handler. A warning that returns, a message, or a
calling handler runs as it would anyway, and the transfer continues. The
continuation token is made before the engine runs, never inside it. Until
2026-11-05 the call used `R_tryCatch()` on `error` and `interrupt` alone,
and the other exits jumped through the C read loop and nghttp2 (#141).

#### 27.4 Re-entrancy

A callback may issue requests, except on the client whose connection it is
reading from, which raises instead of deadlocking.

#### 27.5 R connections as sinks

**Rejected (D-67).** `callback =` covers the use case without routing bytes
through R's connection buffering.

#### 27.6 Implementation record

Retired: see edition 1 §27.6.

### 28. Request Body Sources

**Status:** Built: memory and file bodies, and since W22 (2026-11-04) a
streamed body from a function, `zu_body_stream()` (D-95, §65.7).

#### 28.1 Framing

Known sizes send `Content-Length`, including a stat-ed file.

#### 28.2 Rewindability (D-24)

| Source | Rewindable |
|---|---|
| `NULL`, raw, character | yes |
| file | yes, if its size is unchanged |

`zu_body_rewindable()` is checked by retry (§33.1) and 307/308 redirects
(§19.1); a body that cannot be replayed raises `zu_body_not_replayable`.

#### 28.3 Body and content type

`zu_body_json()` sets `application/json`, `zu_body_form()` sets
`application/x-www-form-urlencoded`, `zu_body_file()` and `zu_body_stream()`
default to `application/octet-stream`, and `zu_body_raw()` sets nothing
unless given `type`. An explicit header always wins. A redirect that drops the
body (a 301, 302 or 303 that rewrites the method to GET, §19.1) drops the
headers that describe it too: `Content-Type`, `Content-Encoding`,
`Content-Language`, `Content-Location` and the body digests (`Content-MD5`,
`Content-Digest`, `Repr-Digest`, `Digest`), as RFC 9110 §15.4 asks (D-107).

### 29. Threading and Process Model

**Status:** Built; W14 adds the one scoped exception.

#### 29.1 Threading

zuhttp creates no threads, with one exception after W14: the DNS helper of
D-59, which never calls the R API and communicates only through a pipe. The
process may still be multithreaded — Security.framework adds two `trustd`
threads after the first HTTPS request.

#### 29.2 Process model

Pools are not shared across a fork (§26.4); finalizers check the PID before
closing a descriptor, so a child's GC cannot close the parent's socket;
Security.framework is unusable in a forked child once the parent has used it.

#### 29.3 Object lifetime across sessions

Configuration is R data and survives serialization; native resources are
external pointers and are rebuilt lazily.

#### 29.4 Thread safety of public objects

Not thread-safe and not required to be; nested use on one thread follows
§27.4.

### 30. Async / Multiplexing

**Status:** Out of scope before 1.0 (D-67).

#### 30.1 Phases

Synchronous, one request at a time. Parallelism is the caller's, via PSOCK or
`future::plan("multisession")` — never a forked plan (§26.4).

#### 30.2 Integrate with `later`, do not invent an event loop

If concurrency is ever built, it registers descriptors with `later` and
returns promises (D-29); synchronous `zu_perform()` MUST NOT become "start
async, then block".

#### 30.3 Not planned

Pipelining. Multiplexing over one connection is HTTP/2 and is planned after
1.0 (§65); until §30 async exists it means sequential streams on a pooled
connection, never concurrent ones (§65.2).

---

## Part 6 — R API

### 31. Functional R API Design

**Status:** Built — all 13 §31.16 workflows pass.

Three levels over one request representation: one-shot verbs, reusable
clients, and explicit composition — synthesising Requests' simplicity, httr2's
functional composition, HTTPX's client/transport architecture, Fetch's
response model and reqwest's layering (§31.15).

#### 31.1 Design principles

1. Simple things are simple: `zu_get(url)`, `zu_post(url, json = x)`.
2. Composition is first-class, with execution only at `zu_perform()`.
3. One internal request model; the verbs are syntax.
4. Clients own reusable policy and resources; requests own request state.
5. Response decoding is explicit.
6. Functional values, not R6.

#### 31.2 Level 1: one-shot verbs

`zu_get`, `zu_head`, `zu_post`, `zu_put`, `zu_patch`, `zu_delete` take `url`
first, then `query`, `headers`, one of `body`/`json`/`form`/`file`, the policy
arguments, `path` or `callback`, and `client =`.

#### 31.3 Level 2: reusable clients

`zu_client(base_url, headers, query, timeout, redirects, verify, max_body,
user_agent, check, decode, transport, pool, retry, middleware, hooks, proxy,
tls)`.
The client is always a named `client =` argument (D-19). `base_url` is joined
textually (D-34). One-shot calls use a PID-guarded default client, replaceable
with `zu_set_default_client()` and reported by `zu_info()`.

#### 31.4 Level 3: explicit composition

`zu_request(method, url) |> zu_query() |> zu_headers() |> zu_body_json() |>
zu_req_timeout() |> zu_perform(client = )`.

#### 31.5 Method and URL are request identity

A request's method and URL are fixed at construction; transformers change
everything else.

#### 31.6 Request body ergonomics

`body`, `json`, `form` and `file` are mutually exclusive; semantic bodies set
their content type unless one is set (§28.3). `file =` is a request body;
the response destination is `path =` (D-45).

#### 31.7 Response ergonomics

Accessors are the contract; `$fields` are not. `zu_resp_raw()` is decoded
bytes (D-9). `zu_resp_text()` chooses an encoding by: explicit `encoding`,
then `charset`, then a BOM, then UTF-8; JSON is always UTF-8; invalid bytes
raise `zu_body_decode_error` unless `on_invalid = "substitute"`.
`zu_resp_json()` parses with `zujson`, and `zu_set_json_backend()` replaces
it (D-88). `zu_resp_xml()` and `zu_resp_html()` hand the raw body to `zuxml`
and `zuhtml` with the `Content-Type` charset as the encoding, which for XML
overrides the document's declaration; HTML also gets the final URL as its base.
An empty body, or one the parser rejects, is `zu_body_decode_error` naming
the format, from one helper shared by all three.

#### 31.8 Response body lifecycle

Bodies are fully consumed into memory, a file, or a callback before
`zu_perform()` returns. The one exception is the pull-based stream of §65.4
(D-92), which the caller asks for explicitly with `zu_perform(stream =
TRUE)`; a response obtained any other way is still complete when it is
returned.

#### 31.9 Client/request configuration merge rules (D-35)

Headers and query merge (request wins per name; `NA` removes an inherited
header). Scalar policy — `timeout`, `retry`, `redirects`, `verify`, `tls`,
`proxy`, `check`, `max_body` — is replaced by the request value. Three
states: argument absent inherits, `NULL` resets to the package default, a
value overrides.

#### 31.10 Derived clients

`zu_client_update(client, …)` returns a new client and shares the pool unless
it changes `pool` (§26.5, D-75). A field set to `NULL` is reset to the package
default by the §31.9 rule; it is never removed from the client.

#### 31.11 Client and request naming

Constructors `zu_client`, `zu_request`; execution `zu_perform`; transformers
`zu_query`, `zu_headers`, `zu_body_*`, `zu_req_*`; responses `zu_resp_*`.
The surface is 63 exports (D-65's 61, and D-88's two; §53).

#### 31.12 Transport as an explicit client dependency

`zu_client(transport = )` takes the native, mock or cassette transport. After
W3 the transport-extension contract (`zu_transport_perform`,
`zu_native_transport`) is internal until a second implementation needs it.

#### 31.13 Middleware and hooks (D-20, D-44)

Policy objects are declarative arguments; middleware is a list of
`function(req, next)`. Retry runs inside middleware, so middleware sees one
logical request. Hooks (`before_request`, `after_response`, `before_retry`,
`after_retry`) observe and cannot mutate; every payload is redacted (§42.2).

#### 31.14 Error-status philosophy (D-33)

Transport failure, error status and decode failure are distinct. `check =
TRUE` by default raises `zu_http_client_error` / `zu_http_server_error`;
`check = FALSE` returns the response for `zu_resp_check()`.

#### 31.15 API design references

httr2, Requests, HTTPX, Fetch, Ky, reqwest — design references, not
dependencies. Edition 1 §31.15 has the links.

#### 31.16 Workflows

The API is judged against 13 workflows, all passing in `test-workflows.R`:
one-line GET; JSON POST; API client with token and base URL; build without
executing; retried idempotent request; streaming download; mocked package
test; per-request timeout override; redirect/error inspection; pool reuse;
`mclapply()`; `saveRDS()` round-trip; text without `charset`.

### 32. Middleware

**Status:** Built — `R/middleware.R`. R-level only; the C core carries no
policy flags.

### 33. Retry Model

**Status:** Built — `R/retry.R`.

`zu_retry(attempts, backoff, base, max_delay, jitter, retry_after,
max_retry_after, attempt_timeout, on)`; `attempts` counts the first try, and
the default policy is `attempts = 1` (D-42).

#### 33.1 When a retry is permitted (D-43)

All three: the failure is retryable (§33.2); the request is replay-safe (an
idempotent method, `zu_req_replay_safe()`, or an `Idempotency-Key` header);
the body is rewindable. Decided once, before the first attempt.

And one more, decided after each attempt: no `callback` byte was delivered
(D-81). Replay safety is a property of the request; a streaming callback's
side effects are a property of the response already under way, and they
cannot be rolled back. Once a callback has received bytes, the attempt's
outcome is the caller's, whatever its status.

#### 33.2 Retryable conditions

| Condition | Retry |
|---|---|
| DNS, connect, I/O failure before any response byte | yes |
| stale pooled connection, nothing of a response received | yes, once, on a fresh connection, not counted: any method when the write failed, an idempotent one when the server closed after reading (D-108) |
| timeout | only if `total` budget remains |
| 408, 429, 500, 502, 503, 504 | yes |
| TLS failure of any kind, including unsupported settings | no |
| other 4xx and 5xx | no |
| reset after a partial response | no |

#### 33.3 Backoff and `Retry-After`

Exponential with full jitter; `Retry-After` honoured in both forms and
clamped to `max_retry_after` (60 s); the budget is checked before sleeping;
sleeps are interruptible.

#### 33.4 Observability

Every retry fires `before_retry` with the attempt, the condition and the
delay, and `after_retry` with the attempt it begins.

#### 33.5 Implementation record

Retired: see edition 1 §33.5.

### 34. Error Model

**Status:** Built; W3 adds the `zuhttp_error` root (D-65).

#### 34.1 Condition hierarchy

The one definition is `src/zuh_error.c` (`k_class[]`, `class_parent()`); R
reads it through `zu_condition()`. This tree is its documentation.

```text
zuhttp_error  (D-65; inherits error, condition)
└── zu_error
    ├── zu_memory_error, zu_overflow_error
    ├── zu_dns_error, zu_connect_error, zu_timeout_error ($phase, §24.1)
    ├── zu_tls_error
    │   ├── zu_tls_certificate_error
    │   ├── zu_tls_hostname_error
    │   ├── zu_tls_handshake_error
    │   ├── zu_tls_pin_error           the pin was compared and did not match
    │   └── zu_tls_unsupported_error   D-56: the backend cannot honour a setting
    ├── zu_http_parse_error, zu_url_error
    ├── zu_proxy_error
    │   └── zu_proxy_auth_error
    ├── zu_redirect_error
    │   └── zu_too_many_redirects
    ├── zu_body_limit_error, zu_body_decode_error, zu_body_not_replayable
    ├── zu_fork_error, zu_io_error
    ├── zu_http_status_error
    │   ├── zu_http_client_error (4xx)
    │   └── zu_http_server_error (5xx)
    └── zu_cancelled_error
        └── zu_interrupted_error
```

`zuhttp_error` goes *above* `zu_error` so that every existing handler keeps
working and the family convention (`<pkg>_error`) holds. The C enum's two
stream signals, `ZUH_ERR_CLOSED` and `ZUH_ERR_WOULDBLOCK`, are below
`ZUH_CODE_PUBLIC_COUNT`'s line, have no class, and reach R as `zu_io_error`
(D-86); `zu_error_codes()` lists the public codes only.

#### 34.2 Payload

Stable integer `code`; message; redacted URL; `phase`; backend and native
code; `retryable`; request and response where they exist.

#### 34.3 No rlang dependency (D-26)

Base R `structure()` + `stop()`, laid out so `rlang::catch_cnd()` works.

#### 34.4 Messages

Each message states what was attempted, what failed, and the likely fix; the
backend code comes last. §61.9 audits the catalogue at 1.0.

### 35. Observability

**Status:** Built — `src/zuh_trace.c`, `R/verbose.R`.

#### 35.1 Timings

`zu_resp_timings()`: `dns`, `connect`, `tls`, `request_write`, `ttfb`,
`response_read`, `total`, `body_bytes_wire`, `body_bytes_decoded`, monotonic.
A phase that did not happen is `NA`, not 0, and `total` is never shorter than
a phase inside it. On macOS after W13, `dns`,
`connect` and `tls` for HTTPS come from Network.framework's establishment
report.

#### 35.2 Connection metadata

`zu_resp_connection()`: `reused_connection`, `remote_ip`, `tls_protocol`,
`tls_cipher` (an IANA name), `trust_backend`, `http_version`, `proxy_used`,
`retries_performed`, `redirect_count` — for the final hop.

#### 35.3 Event trace

`request.start`, `dns.*`, `connect.*`, `tls.*`, `headers.received`,
`body.chunk`, `retry.scheduled`, `redirect.followed`, `request.done`, read
with `zu_resp_trace()` and printed by `zu_verbose()`. Payloads are redacted
before any handler sees them; URLs enter only through `zuh_trace_add_url()`
(D-51), and `redirect.followed` carries the resolved target (D-50).

#### 35.4 Cost

Off by default; a NULL check when off. The log is fixed-capacity and
allocation-free except the two URL-bearing events. The `body.chunk` overhead
on a large download is unmeasured (§51, W18).

### 36. Pluggable Transport

**Status:** Built.

A transport is a function of one request returning one response or signalling
a `zu_error`; it implements network semantics only, never redirects, retries
or merging. `zu_response()` takes a raw body (character is UTF-8-encoded).

#### 36.1 The transport contract

Native, mock and cassette today. The contract is internal until a second
external implementation exists (§31.12, D-65).

### 37. Mocking and Record/Replay

**Status:** Built — `R/mock.R`, `R/record.R`; marked experimental by W3.

`zu_stub(response, method, url, regex, headers, body, times)` for canned
responses; `zu_mock_transport()` for full control;
`zu_cassette_transport(dir, name, mode = c("auto", "replay", "record"))` for
record/replay, uncompressed `.rds` under `tempdir()` by default (D-41), keyed
on the redacted request (D-40), with the extended §42.1 list (D-39).

#### 37.1 Implementation record

Retired: see edition 1 §37.1.

### 38. Authentication Scope

**Status:** Accepted scope. Basic, Bearer and arbitrary headers. Client
certificates post-1.0 on demand (D-67). OAuth, cloud signing, NTLM and
Kerberos belong in middleware or other packages.

### 39. Information API

**Status:** Built — `zu_info()`.

`version`, `http`, `tls_backend`, `trust`, `tls_available`,
`revocation_default`, `tls_capabilities` (D-56), `compression`, `ipv6`,
`proxy_env` (redacted, flagging an ignored `HTTP_PROXY`) and `default_client`.
Reported from C, so it describes the loaded build. Printed as a report meant
for pasting into bug reports.

---

## Part 7 — Security

### 40. Resource Limits and Security Defaults

**Status:** Built.

| Limit | Default |
|---|---|
| `max_header_bytes` | 64 KiB |
| `max_header_count` | 100 |
| `max_header_name` / `max_header_value` | 256 B / 8 KiB (responses; D-85) |
| `redirects` | 10 (D-68) |
| `max_body` (decoded, every sink) | 16 MiB; `Inf` for none |
| `max_decompression_ratio` | 1000 (D-69) |
| `max_redirect_body` | 64 KiB |
| `max_retry_after` | 60 s |

`max_header_bytes`, `max_header_count` and the name and value limits apply
to each response block on its own: the HTTP/1.1 head, an interim 1xx,
chunked trailers, and HTTP/2's HEADERS and trailer blocks (D-101). A field
costs its name, its value and 32 bytes, as RFC 9113 §6.5.2 sizes a header
list, on both protocols; HTTP/2 pseudo-header fields cost nothing. On
HTTP/1.1 a head, a trailer section and a CONNECT reply are also bounded at
`max_header_bytes` of wire bytes, status line and whitespace included, and
only those bytes are ever parsed, so where the reads split cannot change
the outcome. Every one of these limits is `zu_http_parse_error`, except
the CONNECT reply's wire bound, which is `zu_proxy_error` (§20.3).

Plus: checked integer arithmetic, no network-sized stack allocation, no CRLF
injection, strict framing, verification on by default, credentials stripped
across origins, proxy credentials confined to the proxy.

### 41. Memory Management

**Status:** Built — `src/zuh_alloc.c`.

All allocations go through `zuh_alloc`/`zuh_realloc`/`zuh_free` with overflow
checks, accounting, and OOM injection for the offline suite (0 leaks at every
injection point on the URI resolve path). No pointer into R memory is kept
across calls.

### 42. Secret Redaction (D-27)

**Status:** Built — `src/zuh_redact.c`, called from R so the policy has one
definition.

#### 42.1 What is redacted

Headers `Authorization`, `Proxy-Authorization`, `Cookie`, `Set-Cookie`,
`X-Api-Key`, `X-Auth-Token`, the cloud object stores' (D-112:
`x-amz-security-token`, `x-amz-s3session-token`,
`x-amz-server-side-encryption-customer-key`,
`x-amz-copy-source-server-side-encryption-customer-key`,
`x-goog-encryption-key`, `x-goog-copy-source-encryption-key`,
`x-ms-encryption-key`, `x-ms-copy-source-authorization`) and a configurable
list; URL userinfo, including a
proxy setting's, in either spelling the engine accepts (`http://u:p@host:port`
or a bare `u:p@host:port`); query and
form parameters named `access_token`, `api_key`, `apikey`, `signature`, `sig`,
`client_secret`, `password`, `passwd`, `pwd`, `secret`, `token`,
`refresh_token`, `id_token`, `private_key`, `auth_token`, `session_token`,
and a presigned URL's `x-amz-signature`, `x-amz-credential`,
`x-amz-security-token`, `x-amz-s3session-token`, `x-goog-signature`,
`x-goog-credential` (D-112)
(exact, case-insensitive, on the percent-decoded name, so `%74oken` is
`token`; extend with `zuhttp.redact_params`). Values render as `<redacted>`,
never a prefix, and the name keeps its original spelling. The redactor does not use the URI parser —
the malformed URL is the one an error is about — and anchors the scheme
match. The fragment is redacted as the query is, and
so is a URL in the value of any displayed header, whatever its name (D-113);
a header value of undeclared bytes that may hold one is hidden whole. A value
with several URLs, such as `Link`, has each of them redacted (#381). In a
fragment a name also starts after `/`, `!` or `#`, as client-side routes are
written. A form body over 1 MiB becomes `<redacted>` without being copied.
Known gap: outside a header value, a URL nested inside a query value is not
descended into; percent-encoded, it is not in a header value either.

#### 42.2 Where it applies

A text the formatting layer cannot redact within its bounds (1 MiB in, 2 MiB
out) is shown as the marker in full and never raised over: redaction runs
inside condition construction, printing, hooks and cassettes, where an error
would replace the diagnostic the caller was about to see (review #180). A
form body is redacted as bytes; a NUL in it is dropped first (review #177).

`print()`/`format()` of requests and responses; condition messages and
payloads; trace and hook payloads; cassettes; `zu_resp_url()` (D-52); verbose
output; the request a response keeps, `resp$request` (D-114). The one
exception is the caller asking for their own header by name.

`resp$request` is there because `serialize()` writes every field of a
response. The response's own fields are what the transport returned,
`Set-Cookie` included. Three things in the kept request are not redacted, at
this egress or any other: a body that is not a form, a name §42.1 does not
list, and the variables a callback or body function can see, which
`serialize()` writes with the function.

#### 42.3 Implementation constraint

Redaction works on a copy. The caller's request and the one a transport is
given keep the real values, so both stay executable. The copy a response
keeps (D-114) is a record and is not meant to be performed again. Redaction
runs on every response, after the server has answered, so it must not raise.

#### 42.4 Testing

`test-redact.R` greps every egress for a canary credential. A new egress
without a canary arm is a defect.

### 43. Fuzzing

**Status:** Partial — thirteen targets (W9's DER walker, the eleventh in
the list below, is not written yet), all with oracles on their results
(#239, #247); corpus replay on three OSes in CI; the 24 h soak per target
(§61.8) is W17.

Targets: response parser, chunked decoder, headers, URI, redirect, proxy
environment, inflate limits, body path, redaction, and the **engine** — the
whole request path through the D-72 seam, with termination, the `max_body`
bound and per-input allocation balance as oracles (9.1M executions in its
first 10-minute soak, clean). W9 adds the DER walker as the eleventh, and W20
the HTTP/2 session fed hostile frame input through the D-72 seam as the
twelfth (§65.8), and the pulled body's API, a fuzzed sequence of reads,
peeks, aborts and done checks against a model, as the thirteenth (§65.4,
#229), over HTTP/1.1 and over HTTP/2 against an in-process nghttp2 server,
pooled or not, and through a wire that ends, resets or goes silent part-way
through the body (#248); the fourteenth is the connection pool, a fuzzed sequence of acquires,
releases for every §26.3 reason, a server closing an idle connection, an
injected clock, clears and forks against a reference model of §26 (#247).
The harness stands in for `zuh_fork.c`, so a fork is a change of process id
it controls. Each harness builds against libFuzzer and against a plain
replay driver, so the corpus is a regression suite everywhere, Windows
included.
Only curated seeds are committed.

A sanitizer only reports a crash, and a wrong byte count, an inconsistent
limit or a readable aborted stream crash nothing; the review of 2026-11-09
found 16 such bugs in code every target reached. So every target that can
carry an oracle on its results does: the body path compares whole and
one-byte reads and three framings of one payload (#227), the engine checks
that every request it wrote is framed by its Content-Length (#228), the
pull target checks every result against its model (#229) and that a
connection goes back to the pool only after a clean end or a clean HTTP/2
cancel, then serves the next request whole (#248), and the pool
target checks which connection every acquire returns, every counter
`zu_pool_stats()` reports, both caps, and how often each connection was
closed and freed: once each when the pool discards it, never closed when a
fork drops it (#247). Its first run found #265, a clear in a forked child
that closed the parent's connections.

The response, chunked and headers targets are checked against a second
reading of the grammar (#239). `fuzz/http_grammar.h` writes RFC 9110's
token and field-value, RFC 9112's status line, field block and chunked
coding out again, sharing no code with `src/`. It applies only the
leniencies RFC 9112 lets a recipient choose and the §40 limits, and each
place where it is less strict than the ABNF says which choice zuhttp made:

- **response:** the head parsed whole agrees with the grammar on the
  verdict, the status, version, reason, field list and `consumed`. The
  same bytes offered a byte at a time with the `last_len` hint are accepted
  exactly when the whole parse accepts them. An accepted head written back
  out parses to itself. `zuh_response_decide_framing()` agrees with the
  §18.1 table and RFC 9112 §6, for GET and for HEAD. That model found #268.
- **chunked:** the input decoded whole, at a chosen split, a byte per call,
  and at every split of a short input agrees with an independent RFC 9112
  §7.1 decoder. Once done, the payload, trailers and surplus agree. While
  more is needed, every payload byte that has arrived has been delivered.
  After a refusal the caller holds a prefix of the payload and nothing
  from the failed call. picohttpparser skips a chunk extension without
  parsing it. zuhttp is held to that reading exactly, and the reading to
  accepting everything the strict ABNF accepts. An accepted body
  re-encoded in other chunk sizes decodes to itself.
- **headers:** both validators agree with the grammar, and
  `zuh_headers_add()` agrees with them and the §40 limits. An accepted
  field is written as exactly `name: value` CRLF. Parsed back, it is the
  same field less its OWS.

Each oracle was shown to fail. A bare CR taken as a line end, an
off-by-two `last_len` hint, a byte dropped at a chunk boundary, #210's fix
reverted, a CR let through the value validator: each aborts the replay on
a `regress-239-*` seed.

### 44. Static Analysis

**Status:** Partial — warnings-as-errors for project C on three compilers;
rchk and sanitizers over the R glue are W1.

### 45. Security Review Requirements

**Status:** Planned (W19) — before 1.0.

External review of the TLS glue and framing; CRLF injection; redirect
credential stripping; certificate failures; malformed proxy responses;
timeout and cancellation cleanup; decompression bombs; ASan, UBSan and
valgrind; no R API off the main thread (which W14 makes non-trivial);
allocation overflow checks.

### 46. Ongoing Security Policy

**Status:** Planned (W19).

#### 46.1 Required artifacts

`SECURITY.md` with a disclosure address, acknowledgement within 72 h, fix or
mitigation of a remotely triggerable memory-safety issue within 14 days, and
supported versions.

#### 46.2 Dependency watch

Upstream security channels for picohttpparser, uriparser and, after W20, nghttp2 (whose advisories are frequent and HTTP/2-specific, R-19); `tools/update-*` make an update a same-day mechanical change;
`tools/vendor/checksums` (W1) verifies what is vendored.

#### 46.3 The maintainer-count risk

A second maintainer with CRAN rights before 1.0, or the risk stated in the
README (R-6).

---

## Part 8 — Build, Test, Release

### 47. CRAN Build Strategy

**Status:** Partial — builds on all three platforms; the first CRAN
submission is 0.1.0, milestone M0 (D-82), tagged at submission (D-111).

#### 47.1 Per-platform dependencies

| Platform | Link |
|---|---|
| Windows | `-lws2_32 -lsecur32 -lcrypt32 -lz` (+ `-lbcrypt` after W9) |
| macOS | `-framework Network -framework Security -framework CoreFoundation -lz` |
| Unix | `-lssl -lcrypto -lz` |

#### 47.2 DESCRIPTION requirements

`SystemRequirements: OpenSSL >= 1.1.1 (Linux/Unix only), zlib`.

#### 47.3 configure

POSIX `sh`, pkg-config with a compile-and-link fallback, respects
`PKG_CPPFLAGS`/`PKG_LIBS`, uses R's compiler, writes only inside the package,
and names the missing package per distribution. `dash -n` in CI (W1).

#### 47.4 Windows toolchain: TLS 1.3 structures are missing from Rtools

Rtools' mingw-w64 declares the TLS 1.3 constants but not `SCH_CREDENTIALS` /
`TLS_PARAMETERS`, at any `_WIN32_WINNT` (S1, re-confirmed on Rtools45). D-64
is the only way the local declaration ships.

#### 47.5 CRAN policy constraints

No network in examples or tests by default (network tests need
`ZU_TEST_NETWORK=1`, not merely `NOT_CRAN`); no writes outside `tempdir()`;
no compiled-code output outside R's facilities. The Secure Transport pragma
NOTE went with Secure Transport (W13).

### 48. Vendoring Policy

**Status:** Built; checksums are W1.

Permissive licence, small, narrow, maintained, no hidden runtime, easy
updates. Each vendored library has `VENDOR` (version, commit, licence,
modifications) and a `tools/update-*` script. After W1,
`tools/vendor/{manifest.tsv,checksums.sha256,verify}` follows the family
layout and runs in CI.

| Component | Version | Licence | Lines | Modifications |
|---|---|---|---|---|
| picohttpparser | `f4d94b4` | MIT | 0.8k raw | none |
| uriparser | 0.9.8, eight files | BSD-3-Clause | 7.0k raw, 3.9k code | allocations routed through `zuh_alloc` (§8.2) |
| nghttp2 `lib/` (D-89, vendored in W20) | 1.71.0 (2026-11-02) | MIT | 23,133 raw `.c` incl. the 4,980-line generated Huffman table; 26 `.c` + 26 `.h`; `nghttp2.h` 6,899 lines; 20,281 code (2026-11-03) | listed below |

**nghttp2 patches**, each recorded in its `VENDOR` and re-applied by
`tools/update-nghttp2`:

1. `NDEBUG` defined, so the 127 `assert()` calls compile out.
2. The thirteen `abort()` calls after `assert(0)` on unreachable `switch`
   arms return an error instead (`R CMD check` rejects a compiled call that
   can terminate R): ten in `sfparse.c` return `SFPARSE_ERR_PARSE` (the void
   `sfparse_base64decode()` empties its output), and three in
   `nghttp2_session.c` return `NGHTTP2_ERR_CALLBACK_FAILURE` or, from the two
   `uint32_t` settings getters, 0. The count was three when this list was
   written from `nghttp2_session.c` alone; the vendoring script found the
   other ten (2026-11-04) and now fails if the count changes.
3. `nghttp2_map_print_distance()` in `nghttp2_map.c`, which writes to
   stderr and was guarded by `!WIN32` only, is compiled only under
   `DEBUGBUILD`; `nghttp2_debug.c`'s `vfprintf(stderr)` is already under
   `DEBUGBUILD`, which stays undefined.
4. `NGHTTP2_STATICLIB` defined, so `NGHTTP2_EXTERN` is empty and
   `$(C_VISIBILITY)` hides every nghttp2 symbol (D-66, R-3); `BUILDING_NGHTTP2`
   defined as the upstream builds do.
5. `nghttp2ver.h` generated from `nghttp2ver.h.in` (`@PACKAGE_VERSION@` →
   `1.71.0`, `@PACKAGE_VERSION_NUM@` → `0x014700`) and committed; the vendor
   script regenerates and checks it.
6. `HAVE_CONFIG_H` left undefined, which skips `config.h` at its 52 guarded
   includes; `src/Makevars` defines instead `HAVE_ARPA_INET_H`,
   `HAVE_NETINET_IN_H`, `HAVE_CLOCK_GETTIME`, `HAVE_DECL_CLOCK_MONOTONIC=1` on
   Unix and `HAVE_WINDOWS_H`, `HAVE_GETTICKCOUNT64` on Windows.

`lib/` links nothing and makes no system call beyond `htonl()`/`ntohl()` and
the clock read of its `RST_STREAM` rate limiter; there are no `#pragma`
lines, no `printf`, `puts`, `exit()` or `rand()`. `tools/update-nghttp2`
compiles the patched tree and fails if any object references `abort`,
`exit`, the `printf` family, `stderr`, `stdout`, `rand` or an assert handler;
the vendor workflow re-runs it from upstream's tarball and requires the
committed tree byte for byte. `sfparse.{c,h}` (MIT,
1,958 lines) ship inside `lib/` and count above.

### 49. Licensing

**Status:** Built.

#### 49.1 Package license

MIT: `License: MIT + file LICENSE`, the two-line `LICENSE`.

#### 49.2 Third-party attribution

`inst/COPYRIGHTS` per component; full texts installed under `licenses/`,
kept equal to `src/vendor/*/LICENSE` by `tools/check-vendor-licenses` (#52);
`LICENSE.note` summarises. picohttpparser is MIT, uriparser BSD-3-Clause,
and nghttp2 (W20) MIT, copyright Tatsuhiro Tsujikawa and the nghttp2
contributors, installed the same way.

#### 49.3 System TLS

OpenSSL, zlib and the platform stacks are linked, not distributed, and are
named in `COPYRIGHTS` for the reader.

### 50. Testing Strategy

**Status:** Partial — see §50.4 and §50.6.

#### 50.1 Test the engine, not just the seam (D-28)

| Level | Substitutes | Exercises | Used for |
|---|---|---|---|
| R transport mock | everything below R | API, merging, middleware | ergonomics; downstream packages |
| `zuh_stream` mock | sockets and TLS | parser, framing, pool, redirects, decompression, body path — and, through the D-72 seam, the whole engine | most of zuhttp's own tests (`ctest/`, 1,630 checks) |
| local servers | nothing | the whole stack | integration: webfakes, a raw-bytes server, `openssl s_server`, a logging proxy |

#### 50.2 Unit tests

Every row of §18.1, §19.1, §28.2, §33.2 and §40 is a test; so are §20.2
matching, §24.2 arithmetic, §31.7 charset fallback and §42.4 canaries.

#### 50.3 Parser corpus

Malformed inputs are fixture files shared with the fuzzer as seeds.

#### 50.4 Integration server

**Partial.** `openssl s_server` for the TLS matrix; `httpbin.org` for the rest,
which is the one third-party dependency that can redden CI without a code
change. W4 replaces it with go-httpbin started in CI on all three runners,
reached through `ZU_HTTPBIN_URL`, and adds real slow and stalled endpoints so
timeouts are tested against servers that actually stall.

#### 50.5 TLS integration tests

Against committed certificates, on every backend, in CI: trusted,
untrusted issuer, wrong host, expired, not yet valid, `ca_file` replace,
`ca_extra` add, pin match, pin mismatch, and matching-pin-over-untrusted-chain.
Negative rows are mandatory from a backend's first commit (S0 F-3: a build
that accepted every certificate). Rows a backend refuses skip via
`skip_unless_tls_supports()`. The two CAs and five leaves live in
`tests/testthat/fixtures/tls/`, made by `tools/make-tls-fixture` with their
provenance recorded (review #193): generating them at test time let a CLI
change retire the matrix silently. The live leaves are valid for 397 days,
the most Apple's SecTrust accepts for a TLS server certificate, and
`test-certs.R` fails, naming the generator, when they are within 45 days of
expiry. The `openssl` CLI still serves them and computes the independent
pin, so the matrix needs a POSIX shell and Windows runs none of it; W8 ports
it so the Windows backend is tested by the same rows.

#### 50.6 Concurrency and lifecycle tests

Built: `mclapply()` with a pooled client (both hazards), `saveRDS()`
round-trip, callback errors, nested requests. Open: interrupt at every phase
with no leaked descriptor under ASan and valgrind (W11), finalizers under GC
and in a forked child (W4).

### 51. Performance Targets

**Status:** Unmeasured except LOC — W18.

#### 51.1 Architectural targets

Low per-request overhead, connection reuse, zero-copy header parsing,
streaming without whole-body copies, bounded allocations. TLS session
resumption is off on every backend (D-102): a resumed handshake skipped
trust evaluation on Network.framework (#307).

#### 51.2 Benchmarks

1,000 sequential keep-alive GETs over HTTP and HTTPS; 100 fresh-connection
HTTPS requests; 1 MB to memory; 100 MB streamed to a file; a 10 MB gzip
response; the same with a `body.chunk` hook — each against `curl` on each
platform.

#### 51.3 Pass/fail thresholds

| Metric | Target | Abort | Measured |
|---|---|---|---|
| p50 local keep-alive GET vs `curl` | ≤ 1.5× | > 2× | — |
| 100 MB streaming throughput vs `curl` | ≤ 1.2× | > 1.5× | — |
| peak RSS, 100 MB stream | < 16 MB over baseline | any full-body allocation | 0 KiB (2026-09-08) |
| allocations per simple request | < 50 | > 200 | — |
| project-owned C, code lines | ≤ 10,000 (D-97; 8,000 until 2026-11-04) | > 12,000 | **7,989** (2026-11-04, W20) |
| total C incl. vendored | ≤ 25,000 | > 40,000 | **32,791** (2026-11-04, W20; nghttp2 20,281) — exceeded |
| source tarball | ≤ 2 MB | > 5 MB | 504 KB (2026-11-04, W20) |
| cold compile, one core | ≤ 90 s | > 180 s | **11 s** (2026-10-29, macOS, Intel i5-8500B, `MAKEFLAGS=-j1`) |

Project-owned C is at 80% of its target with W7, W8, W9, W10 and W14 still to
add (estimated +900 lines). R-4 is now a live risk, not a hypothetical one.

nghttp2 (D-89) is vendored and counts in the "total C incl. vendored" row
only, never in the project-owned row. Measured on the W20 build with the
`tools/check-code-lines` method (cloc, code lines): nghttp2 `lib/` is 20,281,
and the total is 32,791, over the 25,000 target and under the 40,000 abort
threshold. The target was set for a client with two small parsers; the row
reads as exceeded, not as met, and the target is not raised to hide it.

The project-owned part of HTTP/2 after W20 is `src/zuh_h2.c` (about 450 code
lines) and the engine, TLS and R-glue changes around it. It took project-owned
C from 7,961 to 8,161; moving the test-only mock stream out of `src/` (§11)
brought it back to 7,989, eleven lines under the 8,000 budget of the time.
W21 and W22 could not fit in eleven lines, so the budget is 10,000 from
2026-11-04 (D-97), sized to the work still planned rather than to what was
left.

### 52. Compatibility Targets

**Status:** Accepted. Windows x86_64 (ARM64 when Rtools allows), macOS arm64
and x86_64, Linux x86_64 and arm64; portable C99; no compiler extensions in
project code, except Apple blocks in the macOS backend, which
Network.framework's C API requires. On macOS, direct HTTPS works on every
version R supports; HTTPS through a proxy needs macOS 14 (D-63).

### 53. API Stability

**Status:** Built (W3).

Only the R API is stable. 0.1.0 exports 67 functions: the 63 below, since
W21 `zu_resp_read()`, `zu_resp_abort()` and `zu_resp_trailers()`
(§65.3–§65.5), and since W22 `zu_body_stream()` (§65.7). The 63 are D-65's 61, trimmed from 75
by exactly these 14 removals: the six `zu_client_*` verb wrappers are removed;
`zu_transport_perform`, `zu_native_transport`, `zu_error_codes`,
`zu_code_retryable`, `zu_is_secret_header`, `zu_is_secret_param`,
`zu_redact_form` and `zu_redact_headers_for_display` are internal.
`zu_redact_url`, `zu_redact_headers`, `zu_redact_params` and
`zu_set_json_backend` stay exported: the last three are the only supported
way to extend redaction and to replace the JSON backend. D-88 adds
`zu_resp_xml` and `zu_resp_html`. The testing tools
(`zu_mock_transport`, `zu_stub`, `zu_response`, cassettes) are exported and
marked experimental in their help. From 0.1.0 on, an export is removed only
after a deprecation release. C headers stay in `src/`.

### 54. Potential Public C API

**Status:** Out of scope before 1.0. If ever, a small `zuh_client` /
`zuh_request` / `zuh_response` API through a registered table, following the
family's `zukomp-r.h` pattern, exposing no vendored type.

### 55. Documentation Requirements

**Status:** Partial — W12.

User: TLS backends and trust per OS, and what each refuses (a shipped
vignette, #8); getting started (#10); testing code that makes requests (#9);
retries, timeouts and cancellation (#11, after W7); differences from `curl`
and §6.1. Every documented limitation appears in user-facing help.
Developer: stream abstraction, parser ownership, TLS backend contract and
capability mask, cancellation model, allocation ownership, porting.

---

## Part 9 — Plan

The plan itself is [roadmap.md](roadmap.md). This part keeps the constraints
and criteria the plan is judged against.

### 56. Design Constraints

**Status:** Accepted.

1. HTTP only. 2. Native TLS; no vendored cryptography (D-63 — the only
future exception is an engine built on `zucrypt`, which would amend this
line). 3. Small core. 4. Bounded
behaviour. 5. R-first cancellation. 6. Every networking layer mockable.
7. System-native trust. 8. Portable C99 with isolated platform shims. 9. No
hidden runtime. 10. Do not become libcurl.

### 57. Initial MVP

**Status:** Shipped as 0.1.0 (2026-09-10), with a single `total` timeout in
place of §24's phase model.

#### 57.1 Not optional in the MVP

Strict framing (§18.1), redaction (§42) and the fork guard (§26.4) — each is a
breaking change or a security fix to retrofit, and all three shipped.

### 58. Phase 2

**Status:** Superseded by the roadmap's milestones M1 and M2.

### 59. Phase 3

**Status:** Unscheduled, "only if justified": native system proxy settings,
Unix-domain sockets, OpenTelemetry, Brotli, zstd (the last two via a `zukomp`
satellite, D-54).

### 60. HTTP/2 Policy

**Status:** Built (W20–W22, 2026-11-04) — decided 2026-11-03 (D-89),
shipped in 0.1.0 (D-96); the specification is §65.

HTTP/2 ships in 0.1.0, the first CRAN release (D-96; D-89 first placed it
after 1.0, as the 1.1.0 minor), by vendoring nghttp2's
`lib/` (§48). The four conditions this section set in edition 1 — a real R
workload, parallel HTTP/1.1 insufficient, a small dependency-free library,
the size budget holding — are each met, and the section records how rather
than keeping the policy it once stated:

| Condition | Met by |
|---|---|
| a real R workload benefits | gRPC: `zugrpc` (RFC 0069) is a pure-R gRPC layer on zuhttp's request API, and `zuspark` (RFC 0070) a native Spark Connect client on it; Spark Connect speaks only gRPC over HTTP/2 |
| parallel HTTP/1.1 is insufficient | gRPC needs trailers (its status lives there) and streams that can be reset one at a time; HTTP/1.1 has neither |
| a small library exists | nghttp2 `lib/` alone: C99, links nothing, transport-agnostic through `nghttp2_session_mem_recv2()` / `nghttp2_session_mem_send2()`, so it fits behind the §9 stream contract (§48 has the measured size) |
| the size budget holds | vendored code is not project-owned under §51.3; the project-owned driver is a few hundred lines |

HTTP/2 does not change the project's character: it is HTTP (§61 criterion
10), and it is still HTTP/1.1 and nothing else on every connection that does
not negotiate `h2`. HTTP/3 stays out: it needs QUIC, which no platform TLS
stack zuhttp uses exposes to it, and no consumer asks for it.

### 61. Success Criteria

**Status:** 3 of 14 met — the gate for 1.0.

| # | Criterion | Threshold | Now |
|---|---|---|---|
| 1 | Installs on CRAN toolchains | 0 errors, 0 warnings, §52 platforms | GitHub CI green; not submitted |
| 2 | HTTPS on native trust, no CA bundle | three platforms, no CA file in tarball | **met** |
| 3 | REST workloads need no libcurl | 13 §31.16 workflows with `curl` absent | **met** |
| 4 | Ctrl-C cancels stalled requests | ≤ 200 ms every phase, three front-ends | unmeasured (W11); DNS excluded until W14 |
| 5 | Competitive keep-alive latency | ≤ 1.5× `curl` | unmeasured (W18) |
| 6 | Streaming without full-body allocation | < 16 MB peak over baseline | **met** (0 KiB) |
| 7 | Auditable size | ≤ 10,000 project-owned code lines (D-97) | met (7,989, 2026-11-04, after W20) |
| 8 | Fuzzing clean | 24 h per target, 0 reports | 15 min soaks only (W17) |
| 9 | Actionable errors | catalogue review | W19 |
| 10 | HTTP-focused | §4 review per release | met; HTTP/2 (§65) is HTTP, so the criterion is unchanged by D-89 |
| 11 | No builder needed for GET/POST | 3 new users, 5 minutes | W12 |
| 12 | One coherent request model | workflows 4, 7, 12 | met |
| 13 | No httr2 masking | 0 masking warnings | met, not asserted in CI (W1) |
| 14 | Fork- and session-safe | §50.6 | met |

("3 of 14" counts criteria met *and* asserted in CI: 2, 3, 6. Criteria 7, 10,
12, 13 and 14 are met but not all gated by CI.)

### 62. Open Questions

**Status:** Maintained. Answered questions move to the register.

#### 62.1 Blocking — must be answered before CRAN

| # | Question | Answered by |
|---|---|---|
| ~~1a~~ | ~~Which macOS engine?~~ **Answered: Network.framework** (D-63), measured 2026-09-26. | — |
| 2a | Is a local `SCH_CREDENTIALS` ABI-correct? | W15 (D-64) |

#### 62.2 Important — answer before 1.0

| # | Question |
|---|---|
| 6 | OpenSSL baseline: 1.1.1 or 3.x only? (1.1.1 is end-of-life upstream.) |
| 7 | LibreSSL: supported or best effort? |
| 10 | Does the 100 ms checkpoint cost measurable throughput? (W18) |
| 12 | Answered by D-59, pending W14. |
| 19 | Is TLS session resumption worth its pool-key and security complexity? (W18 measures the handshake share first.) |

#### 62.3 Open — may remain open past 1.0

| # | Question |
|---|---|
| 14 | A stable C API (§54)? |
| 15 | Async in this package at all? — **not before 1.0 (D-67)** |
| 16 | An httr2 backend? |
| 17 | An in-memory cookie store? |

### 63. Recommended First Prototype

**Status:** Complete. S0 (macOS spike, GO), S1 (Windows headers), and the §63.2
vertical slice are recorded in edition 1 §63 and the spike `FINDINGS.md`
files.

#### 63.1 Order of work: spikes before slices

Kept as a rule for new platform work: a spike answers a go/no-go question
before code depends on it, and its exit criteria MUST include "shippable on
the target toolchain" — S0 validated an engine CRAN could not ship.

#### 63.2 Vertical slice

Complete 2026-09-08: `zu_get()` → request builder → URI → TCP → TLS → parser →
memory → raw vector, on all three platforms.

#### 63.3 Build both open options

Complete: D-10 and D-11 were decided by building the decision-independent
parts first.

#### 63.4 Measure, then decide

The measurement half is W18.

### 64. Effort Estimate

**Status:** Replaced by per-work-package estimates in the roadmap. Edition 1
estimated 39–46 person-weeks to 1.0; 0.1.0 took four calendar days of
concentrated work and left the items below it at the bottom of the confidence
scale — platform TLS details, measurement, and review — which is where the
remaining estimate sits.

### 65. HTTP/2

**Status:** Built — §65.1, §65.2 (W20), §65.3–§65.6 (W21) and §65.7 (W22),
2026-11-04; D-89 to D-95 Accepted. Every number not marked measured is
unmeasured.

HTTP/2 ships in 0.1.0 (D-96; roadmap M0, W20–W22). It exists so that
`zugrpc` can be a gRPC client in R on zuhttp's request API and `zuspark` a
Spark Connect client on `zugrpc` (§65.9). It MUST change nothing for a
caller who never asks for it: a request to a server that does not negotiate
`h2` is served over HTTP/1.1 exactly as before, by the same engine, and
every HTTP/1.1 test keeps passing unchanged.

Three accessors joined the §53 surface with W21: `zu_resp_trailers()`,
`zu_resp_read()` and `zu_resp_abort()` (D-91 to D-93).

#### 65.1 Negotiation

**Status:** Built (W20, 2026-11-04), D-90.

Over TLS, ALPN offers `h2` then `http/1.1` on every connection by default.
`zuh_tls_config.alpn` is a list (§15); the engine reads the selected protocol
from `zuh_tls_info` and runs the §65.2 session for `h2`, the HTTP/1.1 path
otherwise. A server that selects nothing is HTTP/1.1. The pool key already
includes ALPN (§26.1), so an `http/1.1`-only client and a default client
never share a connection.

| Backend | Offer | Read back |
|---|---|---|
| OpenSSL | `SSL_set_alpn_protos()` | `SSL_get0_alpn_selected()` |
| Network.framework | `sec_protocol_options_add_tls_application_protocol()` | `sec_protocol_metadata_get_negotiated_protocol()` |
| Schannel | `SEC_APPLICATION_PROTOCOLS` in the first `InitializeSecurityContext` buffer | `QueryContextAttributes(SECPKG_ATTR_APPLICATION_PROTOCOL)` |

Each backend reports `ZUH_TLS_CAP_ALPN` in its capability mask (§15); all
three offer ALPN.

The client option is `zu_client(http2 = c("auto", "required", "off"))`,
merged by the §31.9 rules. `"auto"` is the default described above.
`"required"` raises `zu_connect_error` when the negotiated protocol is not
`h2`, before any request byte is sent, which is what gRPC needs (it has no
HTTP/1.1 fallback). `"off"` offers `http/1.1` alone.

Cleartext HTTP/2 (h2c) is prior knowledge only: `zu_client(http2 =
"required")` on an `http://` URL sends the connection preface and SETTINGS
directly, as a local Spark Connect server on port 15002 expects. zuhttp
never sends `Upgrade: h2c` and never accepts a `101` switching to it: the
upgrade path was dropped by RFC 9113 and no consumer needs it. With
`"auto"`, `http://` is HTTP/1.1. h2c applies to direct connections only; a
hop through an HTTP proxy is HTTP/1.1 absolute-form (§20.3), and HTTPS
through CONNECT negotiates ALPN inside the tunnel.

The negotiated protocol is reported as `zu_resp_connection()$http_version`,
`"HTTP/2"` or `"HTTP/1.1"` (§35.2): the form it already had for HTTP/1.x, so
an existing caller comparing against `"HTTP/1.1"` is unaffected. `zu_info()$http`
lists the protocols the build speaks, `c("HTTP/1.1", "HTTP/2")`.

#### 65.2 Session model

**Status:** Built (W20, 2026-11-04), D-89.

One `nghttp2_session` per connection, owned by the pooled connection and
freed with it, inside the §9 stream contract: the driver, `src/zuh_h2.c`,
moves bytes between the `zuh_stream` and
`nghttp2_session_mem_recv2()` / `nghttp2_session_mem_send2()`. nghttp2 never
sees a socket, a TLS object or a descriptor; the `send` and `recv` callbacks
are not installed. The driver's loop is the §25.1 loop: poll in slices of at
most 100 ms, feed what arrived, drain what is pending, check for interrupts
between slices, and apply the §24 deadlines to each wait. nghttp2 creates no
thread and calls nothing of R's (§29.1, constraint 9).

The engine is synchronous and performs one request at a time (D-67), so a
connection carries at most one open stream. Multiplexing therefore means
pool-level reuse — the next request on the same key reuses the connection
and opens the next stream, with no handshake and no preface — never
concurrent streams, until §30 async exists. `max_per_host` (§26.2) still
bounds connections; a second connection to one host is opened only when
the first is busy or gone.

The request path above the stream is unchanged: §17 builds the request,
which the driver renders as pseudo-headers (`:method`, `:scheme`,
`:authority`, `:path`) plus the header block; §19 redirects, §20 proxy
choice, §21 decoding, §27 sinks, §33 retries and §42 redaction run as for
HTTP/1.1. Three HTTP/2 rules apply at the driver:

- Connection-specific headers are not sent on a stream: `Connection`,
  `Keep-Alive`, `Proxy-Connection`, `Transfer-Encoding`, `Upgrade`, and
  `Host`, whose value becomes `:authority`. `te` is sent only with the value
  `trailers` (RFC 9113 §8.2.2); any other value raises `zu_http_parse_error`
  before a byte of the request is written. Not before connecting: under
  `"auto"` the protocol is known only once ALPN has answered.
- Response field names reach R as they arrive, which over HTTP/2 is always
  lowercase (RFC 9113 §8.2.1); `zu_resp_header()` matches case-insensitively
  (D-16), so only code reading `names(zu_resp_headers())` exactly sees the
  difference. They are not re-cased: no canonical capitalisation exists, and
  inventing one would make HTTP/1.1 and HTTP/2 disagree differently.
- The response body is the DATA frames of the stream, ended by `END_STREAM`;
  there is no chunked coding and no close-delimited body. A `content-length`
  that disagrees with the bytes received is `zu_http_parse_error` (RFC 9113
  §8.1.1), and §18.1's HTTP/1.1 rows do not apply.
- Every failure reaches R as a §34.1 class (D-86): a malformed frame, an
  HPACK error or a header outside §40's limits is `zu_http_parse_error`, and
  a `RST_STREAM` or `GOAWAY` from the server is `zu_io_error` carrying the
  HTTP/2 error code as its native code. A connection that received `GOAWAY`
  is never pooled (§26.3).

Settings sent: `SETTINGS_ENABLE_PUSH = 0` (a pushed stream is refused and
reset), `SETTINGS_MAX_HEADER_LIST_SIZE = max_header_bytes`, and
`SETTINGS_MAX_CONCURRENT_STREAMS = 1`, and `SETTINGS_INITIAL_WINDOW_SIZE`
with the connection window both at 4 MiB (`ZUH_H2_WINDOW`), granted back
only as bytes leave the driver for the body pipe (§65.4). Measured on
2026-11-04 over loopback h2c, 256 MiB pulled in 1 MiB pieces, median of
three: 64 KiB 71 MB/s, 256 KiB 205 MB/s, 1 MiB 250 MB/s, 4 MiB 263 MB/s.
Loopback hides the round trip, and a window divided by it is the most a
stream carries: at 50 ms, 1 MiB is about 20 MB/s and 4 MiB about 80 MB/s.
The window costs this process no memory, since bytes are received only when
the caller reads; it bounds how far an unread server runs ahead, which is
the cost 4 MiB was weighed against. nghttp2's own limits on the HPACK dynamic table and on
`RST_STREAM` rate are kept at their defaults. The header limit is enforced
by the driver on each block, counted as HPACK counts (name, value and 32
bytes per field) but without the pseudo-header fields, the same rule as
HTTP/1.1 (D-101), so it does not rely on the server honouring the setting.

The HTTP/2 connection is itself a `zuh_stream`, a wrapper that owns the
transport and the session, so the §26 pool stores, evicts and frees it
unchanged; its `read` and `write` are absent, since bytes on it only make
sense as frames. Its §26.2 probe differs from HTTP/1.1's: an idle h2
connection is readable whenever the server sends SETTINGS ACK, WINDOW_UPDATE
or PING, so the probe feeds what arrived to the session, answers it, and
reports the connection stale only on EOF, GOAWAY, a protocol error, or
exhausted stream ids. A protocol error in what arrived does not come back as
an error: nghttp2 queues its own GOAWAY and stops reading, so the probe asks
the session whether it still reads and still allows a request (found by the
review tests, #147). nghttp2 allocates through `zuh_alloc` (§8.2), so §43's
allocation-balance oracle and the allocation-failure tests cover it, and its
`NGHTTP2_ERR_NOMEM` is `ZUH_ERR_NOMEM`, never a protocol error that would
blame the server (#139).

#### 65.3 Trailers

**Status:** Built (W21, 2026-11-04), D-91.

`zu_resp_trailers(res, name = NULL)` returns the trailing header block: all
of it as a named character vector when `name` is `NULL`, and one name with
`zu_resp_header()`'s semantics otherwise (D-16: case-insensitive, a character
vector, length 0 absent, more than 1 repeated, never comma-joined, encoded
per D-84). Trailers and headers are never merged. They are bounded by the
§40 header limits as a block of their own, so the two blocks together may
reach twice `max_header_bytes`, and a trailer block over the limits is
`zu_http_parse_error` after the body has been delivered to the sink, which
then aborts (§27.1).

`NULL` and empty differ (D-98): on a pulled body `zu_resp_trailers()` is
`NULL` until the body has been read to a clean end, and stays `NULL` after
`zu_resp_abort()` or a failure, whose trailers are unknown; an empty named
vector means the stream ended with none. gRPC tells a dropped trailer block
from an empty one this way. A mock response is built with
`zu_response(trailers = )` and follows the same rule, and a cassette records
the block and replays it.

A Trailers-Only response — one HEADERS block that ends the stream — reaches
the caller as a response with those headers, an empty body and no trailers.
It is never an error. For chunked HTTP/1.1 the same accessor returns the
§18.2 trailers.

The request header `te: trailers` reaches the wire unchanged, in both
protocols; gRPC servers use it to detect proxies that drop trailers. A test
asserts the bytes, since nothing in the engine strips it today.

#### 65.4 Pull-based response stream

**Status:** Built (W21, 2026-11-04), D-92.

`zu_perform(req, stream = TRUE)` returns once the response headers have
arrived, with the body unread, and the response is an open stream.
`zu_resp_read(res, n)` returns up to `n` decoded bytes (§21 applies, so they
are decoded bytes as D-9 requires) and a raw vector of length 0 at the end
of the body; after that, `zu_resp_trailers()` is complete. Reading past the
end returns length 0 again. The response is finished when the stream ends,
when `zu_resp_abort()` is called, or when its finaliser runs; an unfinished
stream makes its connection unpoolable (§26.3).

Flow control is the caller's pace: the driver grants window
(`nghttp2_session_consume()`) only for bytes the caller has taken, so an
unread stream stops the server after one window, which is what a gRPC
iterator relies on for back pressure. `max_body` is enforced across the
whole stream, not per read, so a long stream needs `max_body` raised
(`Inf` for none). Every wait inside `zu_resp_read()` is a §25.1 wait:
interruptible at the checkpoint, and bounded by the request's `timeout`
afresh on each call (the engine takes it separately from the attempt's
share of the budget, `zuh_get_opts.body_timeout_ms`; review #181), since one
`total` budget across a stream the caller reads at its own pace would end it
for being read slowly. A caller with an absolute deadline for the whole
stream, zugrpc's call deadline, passes what is left of it as
`zu_resp_read(timeout = )`, which bounds that one call instead and, run out,
raises `zu_timeout_error` and ends the body as any failed read does (#173); the phase
timeouts of §24 take over when W4 and W7 build them. An interrupt ends the
body and closes its connection.

A response that a transport did not stream — a mock, a cassette — keeps
its whole body, and `zu_resp_read()` serves it in the same pieces, so code
written against the pull API is testable without a network.

`stream = TRUE` is mutually exclusive with `path` and `callback` (D-53): a
response has one sink. Retries (§33) and redirects (§19) complete before the
stream is handed back, so `zu_resp_read()` never sees a redirect body or a
retried attempt. The same accessor works over HTTP/1.1, reading from the
§18 framing; the window rule is HTTP/2's alone.

#### 65.5 Cancellation

**Status:** Built (W21, 2026-11-04), D-93.

`zu_resp_abort(res)` ends an open streaming response. Over HTTP/2 it sends
`RST_STREAM(CANCEL)` on that stream, drains nothing, and leaves the
connection poolable: the next request reuses it. Over HTTP/1.1 it closes the
connection, as §26.3 already requires of a body not fully consumed. A second
call is a no-op; a call on a finished response is a no-op. The condition
raised by a later `zu_resp_read()` on an aborted stream is
`zu_cancelled_error`.

A `callback` returning `FALSE` (§27.2) has the same meaning: a reset stream
over HTTP/2, a closed connection otherwise. Interrupts (§25) are unchanged
and are not a cancellation of this kind: an interrupted connection is closed,
never pooled (§25.3), under both protocols.

#### 65.6 Keepalive

**Status:** Built (W21, 2026-11-04), D-94.

`zu_pool(keepalive_time = NULL, keepalive_timeout = NULL)`, in seconds. On
an idle HTTP/2 connection the pool sends a PING once `keepalive_time` has
passed since the last frame in either direction, and evicts the connection
if no ACK arrives inside `keepalive_timeout`. The PING is sent and awaited
inside the next acquire, on the request's clock, since zuhttp has no loop of
its own (§30): a connection whose PING is overdue is probed before it is
handed out, and one whose ACK does not arrive is closed and replaced. The
wait ends at `keepalive_timeout` or at the request's own deadline, whichever
comes first (§24.1; review #145), so `timeout = 2` is never spent waiting 20
s on a peer that silently left. The wait ticks the §25.1 interrupt check, so
R can run, collect garbage and finalize a pulled body that releases its
connection into this same pool: acquire unlinks the entry it probes and
reads the list again from its head after each probe (review #154). Both
unset is the default and means no PING; the idle timeout still applies.
`zugrpc` passes Spark's 60 s and 20 s. HTTP/1.1 connections keep the §26.2
readability probe.

#### 65.7 Streaming request body

**Status:** Built (W22, 2026-11-04), D-95.

`zu_body_stream(req, f)` takes a function that returns the next raw vector
and `NULL` at the end. Over HTTP/2 the driver sends each piece as DATA under
the peer's window and ends the stream after `NULL`; over HTTP/1.1 it sends
chunked, the one case in which zuhttp chunks a request (D-78 is amended by
D-95 for this body alone). The body is not rewindable (§28.2), so a retry or
a 307/308 raises `zu_body_not_replayable`. `f` runs on R's thread under the
§27.3 rules (D-99): any non-local exit from it is stopped at the call and
resumed, unchanged, once the engine has unwound, and the connection is
closed, never pooled. It is a callback for §27.4, so it cannot make a
request on its own client, and over full duplex it cannot read or abort its
own response, which would re-enter nghttp2 from inside its data provider
(`zu_io_error`; review #155). An empty raw vector is a piece of nothing, not
the end, and is asked for again in a loop, interruptibly (#157).

An in-memory body is borrowed from the caller for the engine call. When a
pulled response (§65.4) takes the connection before that body has all gone
out — a server that answers on the request headers — the driver first
copies the unsent part into the connection (`zuh_h2_own_body()`): R may
collect the raw vector once `zu_perform()` returns (review #137).

Half-close works for a bidirectional call. With `zu_perform(stream = TRUE)`
the call returns once the response headers are in, possibly before `f` has
produced the whole body; the pulled body then owns `f`, and every
`zu_resp_read()` sends what the peer's window allows before it reads, so
neither side waits on the other. Shown against grpc-go's `FullDuplexCall`
with a 6.4 MB body, past the server's window.

A mock or cassette transport has no wire, so it collects the pieces into an
ordinary body before the handler sees it.

#### 65.8 Conformance

**Status:** W20's half Built (2026-11-04); the interop server is W21's.

h2spec (MIT, v2.6.0) tests servers, not clients, so it is not zuhttp's
conformance suite; it is noted here so no one reaches for it. The
client-side conformance is grpc-go's interop server (Apache-2.0, pinned tag)
run in Docker on the Ubuntu CI legs behind `ZU_H2_TEST_SERVER`, which
exercises unary, server-streaming, status, metadata and trailers from a
server whose HTTP/2 is grpc-go's. Every other leg replays recorded frames
through the `zuh_stream` mock (§50.1), which is also fuzz target twelve: the
session fed hostile frames through the D-72 seam, with termination,
`max_body`, `max_header_bytes` and allocation balance as oracles (§43). The
W20 end-to-end check is one GET and one POST over h2c and over `h2` with TLS
against a local server on the Ubuntu leg: `tools/h2-test-server.py`, an ASGI
echo app on hypercorn, whose HTTP/2 is the Python `h2` package's. Not
`nghttpd`, as first planned: a server built on the same nghttp2 would agree
with the client's mistakes, and an independent implementation does not. The
offline suite (`ctest/test_h2.c`) drives the whole engine against an
in-process nghttp2 server through the D-72 seam, and every leg checks `h2`
against a public host (`httpbingo.org`).

#### 65.9 Consumers

**Status:** Accepted scope.

- `zugrpc` — RFC 0069,
  [`rfcs/not-started/0069-zugrpc-grpc-client-on-zuhttp-http2.md`](https://github.com/pedrobtz/packages/blob/main/rfcs/not-started/0069-zugrpc-grpc-client-on-zuhttp-http2.md)
  in `pedrobtz/packages`: a pure-R gRPC layer on this section's request
  API. Its §7.2 is the item list W20–W22 implement; its §7.3 is the rejected
  alternative recorded as Appendix A.10.
- `zuspark` — RFC 0070,
  [`rfcs/not-started/0070-zuspark-spark-connect-client.md`](https://github.com/pedrobtz/packages/blob/main/rfcs/not-started/0070-zuspark-spark-connect-client.md):
  a native Spark Connect client on `zugrpc`. Its §4 gate names zuhttp with
  HTTP/2 as the longest pole.

Neither consumer links zuhttp's C; both use the R API. §54 (a public C
API) is unchanged by this section.

---

## Appendix A — Rejected Alternatives

**Status:** Accepted. Full arguments in edition 1.

| Alternative | Why not |
|---|---|
| A.1 Gambit Scheme | a second GC, exception model and runtime inside R |
| A.2 CRUNCH | young toolchain, no runtime advantage once picohttpparser is used |
| A.3 llhttp | ~8k vendored lines against 0.8k, once the framing layer was written and tested anyway (D-10) |
| A.4 Mbed TLS, vendored | duplicates platform cryptography; a private copy is rejected on every platform (D-63). A bundled engine, if ever needed on macOS, comes from `zucrypt` |
| A.5 Static OpenSSL on macOS | 4.64 MB of bundled cryptography |
| A.8 Secure Transport, kept as a fallback below macOS 14 | deprecated, TLS 1.2, and its presence alone keeps the `--as-cran` NOTE (D-63) |
| A.6 R connection sinks | `callback` covers them (D-67) |
| A.7 OCSP fetching, soft-fail revocation | §14.5 (D-62) |
| A.9 HTTP/2 written in project C | framing, the stream state machine, flow control and HPACK are 5,000–7,000 lines where every bug is a security bug, against §51.3's 8,000 project-owned budget; nghttp2 has twelve years of fuzzing under curl, httpd and Node (D-89) |
| A.10 nghttp2 vendored in `zugrpc`, with zuhttp exporting its TLS stream as a C API | duplicates the transport beside zuhttp's, gates on §54 and §36.1, and puts a 30,000-line build in a package of a few hundred R lines (RFC 0069 §7.3; D-89) |

---

## Appendix B — Risk Register

**Status:** Maintained. Retired risks R-1, R-2, R-12 and R-13 are in edition 1.
R-14 is unused.

| ID | Risk | L | I | Mitigation | Trigger |
|---|---|---|---|---|---|
| R-15 | Apple removes Secure Transport | Low | High | **retired by W13**, which removes it (D-63) | — |
| R-18 | Proxied HTTPS on macOS 11–13 has no route after W13 | Medium | Low | a clear `zu_proxy_error`; the README says so | a user who cannot upgrade → the `zucrypt` engine (§13.2) |
| R-3 | Rtools lacks `SCH_CREDENTIALS` | Certain | Medium | D-64's ABI job | ABI unprovable → TLS 1.2 on Windows, documented |
| R-4 | Size budget blown | **Medium, rising** | High | measure per PR (W1); W7–W14 sized before starting | > 10,000 owned code lines (D-97; 8,000 until 2026-11-04) → cut before adding; > 12,000 → revise §1 publicly |
| R-5 | Security defect in own TLS glue, framing or DER walker | Medium | Very high | fuzzing (§43), sanitizers, review (§45) | verification bypass post-release → external audit before the next release |
| R-6 | Bus factor | High | High | second maintainer, or README statement | none at 1.0 → label 1.0 experimental |
| R-7 | Architecture slower than `curl` | Medium | Medium | W18 early | > 2× on keep-alive p50 → premise fails |
| R-8 | Cancellation leaks | Medium | High | D-21; W11's leak tests | leaks under test → fix before any release |
| R-9 | Fork corruption | Low (guarded) | High | PID guard; `ci-fork-guard.R` | — |
| R-10 | CRAN friction | Medium | Low | W16 | — |
| R-11 | No adopter | Medium | Medium | ship 0.2.0 to real users; ask | no interest by M2 → stop at M2, do not take on §46 |
| R-16 | Untested merges: same-repository PRs get no CI | **Certain** today | High | W1 (D-70) | — |
| R-17 | Helper-thread DNS (D-59) touches R or leaks without bound | Low | High | never calls R; cap of 8 abandoned lookups; W14 tests under TSan | any R API from the thread → revert to D-30 |
| R-19 | An nghttp2 security advisory lands after 0.1.0 ships; or a patched nghttp2 object fails `R CMD check`'s symbol scan on one CRAN flavour | Medium | High | §46.2 watch; `tools/update-nghttp2` re-applies the §48 patches; W20's first exit criterion is the scan on every §52 leg | scan fails on a flavour W20 cannot reach → HTTP/2 off on that flavour, stated in `zu_info()$http` and the README |
