# §37 record/replay.
#
# A cassette is a list of interactions in one uncompressed .rds file. Three
# decisions shape the file, and each is a trap avoided rather than a taste:
#
# 1. WHAT IS ON DISK IS ALREADY REDACTED. Not redacted on read, not redacted
#    on print — redacted before the bytes are written, because the failure
#    mode §42 exists to prevent is a credential committed to a repository in
#    a test fixture. A cassette is the one egress that outlives the session.
#
# 2. THE MATCH KEY IS COMPUTED FROM THE REDACTED REQUEST. The obvious design
#    keys on the real URL and stores only a hash of it, but a hash of a URL
#    whose shape is known is brute-forceable, and "we only stored the hash"
#    is how credentials leak from fixtures. Keying on the redacted form means
#    two requests differing only in their secret collapse to one interaction
#    — which is also the behaviour a test wants, since the secret is not
#    supposed to change the response.
#
# 3. THE FILE IS UNCOMPRESSED. A compressed cassette would hide a plaintext
#    credential from a byte-level scan, which would make the §42.4 canary
#    weaker than it looks while appearing to pass. The canary greps the file
#    itself, so the file has to be greppable.

cassette_file <- function(dir, name) file.path(dir, paste0(name, ".rds"))

cassette_read <- function(dir, name) {
  f <- cassette_file(dir, name)
  if (!file.exists(f)) {
    return(list())
  }
  out <- readRDS(f)
  if (!is.list(out)) list() else out
}

cassette_write <- function(dir, name, interactions) {
  if (!dir.exists(dir)) {
    dir.create(dir, recursive = TRUE)
  }
  saveRDS(interactions, cassette_file(dir, name), compress = FALSE)
  invisible(interactions)
}

# The redacted, storable form of a request, and the key at the same time —
# they are deliberately the same thing, so a key can never carry a secret the
# stored form redacted. See note 2 above.
cassette_request <- function(req) {
  r <- redact_request_fields(req)
  list(
    method = toupper(r$method %||% "GET"),
    url = r$url %||% "",
    headers = r$headers,
    body = if (length(r$body)) as.raw(r$body) else raw()
  )
}

# Identity of an interaction: method, redacted URL, redacted body. Headers are
# NOT part of the key — they vary with client configuration in ways that have
# nothing to do with which response a server would send, and including them
# makes cassettes miss for reasons a test author cannot see.
interaction_key <- function(rr) {
  paste(
    rr$method,
    rr$url,
    if (length(rr$body)) paste(rr$body, collapse = "") else "",
    sep = "\x1f"
  )
}

cassette_response <- function(resp) {
  list(
    status = zu_resp_status(resp),
    headers = zu_redact_headers_for_display(resp$headers),
    body = as.raw(resp$body %||% raw()),
    url = zu_redact_url(resp$url %||% ""),
    tls_version = resp$tls_version,
    redirects = resp$redirects %||% 0L,
    # §65.3: gRPC's status is here; redacted like any header block.
    trailers = if (length(resp$trailers)) {
      zu_redact_headers_for_display(resp$trailers)
    }
  )
}

replay_response <- function(rec) {
  r <- zu_response(
    status = rec$status,
    headers = rec$headers,
    body = rec$body,
    url = rec$url,
    tls_version = rec$tls_version,
    redirects = rec$redirects %||% 0L,
    trailers = rec$trailers
  )
  r$replayed <- TRUE
  r
}

#' Record and replay HTTP interactions
#'
#' A transport that plays responses back from a cassette on disk, so a
#' downstream package's tests run with no network. In `"auto"` mode it records
#' whatever it has not seen before and replays everything else, which means a
#' test suite is written once against the real service and then runs offline.
#'
#' @section Lifecycle:
#' Experimental (D-65). The testing tools are exported so that package tests can
#' run without a network, and may still change before 1.0; the request
#' functions, response accessors and conditions are the stable API.
#'
#' @param dir Directory holding cassettes. Defaults to a subdirectory of
#'   `tempdir()`, so nothing is written outside the session unless asked.
#' @param name Cassette name; one file, `<name>.rds`, inside `dir`.
#' @param mode `"auto"` records on a miss and replays on a hit; `"replay"`
#'   never touches the network and errors on a miss; `"record"` always
#'   performs the request and overwrites the stored interaction.
#' @param transport The transport used when actually performing a request.
#'   A [zu_mock_transport()] here is how this package tests itself.
#' @return A transport object, for `zu_client(transport = )`.
#'
#' @section What is written:
#' Credentials are removed *before* anything reaches the disk: userinfo and
#' secret parameters in URLs, secret headers in both directions, URLs held in
#' other headers, and form-encoded bodies, all through the §42 policy that the
#' rest of the package uses. A replayed `Location` therefore reads
#' `<redacted>` where the server sent a secret. A cassette is the one egress that outlives the session, so
#' this is the egress where redaction matters most.
#'
#' Requests are matched on method, URL and body — not on headers, which vary
#' with client configuration in ways that do not change what a server would
#' reply. The URL and body used for matching are the redacted ones, so a
#' cassette cannot be made to carry a secret by way of its index.
#'
#' @seealso [zu_cassette_interactions()], [zu_cassette_clear()]
#' @export
#' @examples
#' dir <- file.path(tempdir(), "zuhttp-example")
#' live <- zu_mock_transport(function(req) zu_response(200L, body = "hello"))
#'
#' rec <- zu_cassette_transport(dir, "demo", transport = live)
#' zu_resp_text(zu_get("https://x.test/a", client = zu_client(transport = rec)))
#'
#' # Now offline: the same request never reaches `live`.
#' rep <- zu_cassette_transport(dir, "demo", mode = "replay")
#' zu_resp_text(zu_get("https://x.test/a", client = zu_client(transport = rep)))
#' zu_cassette_clear(dir, "demo")
zu_cassette_transport <- function(
  dir = file.path(tempdir(), "zuhttp-cassettes"),
  name = "default",
  mode = c("auto", "replay", "record"),
  transport = zu_native_transport()
) {
  mode <- match.arg(mode)
  if (
    !is.character(name) || length(name) != 1L || is.na(name) || !nzchar(name)
  ) {
    stop("`name` must be a single non-empty string", call. = FALSE)
  }
  # The cassette is `<name>.rds` inside `dir`: a name with a directory part
  # would write outside it (review #184).
  if (grepl("[/\\\\]", name) || name %in% c(".", "..")) {
    stop("`name` must be a file name, not a path: ", name, call. = FALSE)
  }
  structure(
    list(dir = dir, name = name, mode = mode, transport = transport),
    class = c("zu_cassette_transport", "zu_transport")
  )
}

#' @export
print.zu_cassette_transport <- function(x, ...) {
  n <- length(cassette_read(x$dir, x$name))
  cat("<zu_cassette_transport [", x$mode, "]>\n", sep = "")
  cat("  ", cassette_file(x$dir, x$name), "\n", sep = "")
  cat("  ", n, " interaction(s)\n", sep = "")
  invisible(x)
}

#' @export
zu_transport_perform.zu_cassette_transport <- function(transport, req) {
  # §65.7: a cassette records and matches bodies, so a streamed one is
  # collected first, as for zu_mock_transport().
  req <- collect_body_stream(req)
  rr <- cassette_request(req)
  key <- interaction_key(rr)
  tape <- cassette_read(transport$dir, transport$name)
  hit <- Position(function(i) identical(i$key, key), tape, nomatch = 0L)

  # A retry is a new attempt, not a lookup: in auto mode the first attempt's
  # 503 was recorded, then replayed to every retry, and that 503 was what
  # later runs replayed though the server had answered 200 (the bug hunt's
  # R-layer slice). A retry goes to the network and replaces the entry, so
  # the tape ends holding the response the call finished with.
  retrying <- transport$mode == "auto" && isTRUE((req$attempt %||% 1L) > 1L)
  if (transport$mode != "record" && hit > 0L && !retrying) {
    return(replay_response(tape[[hit]]$response))
  }

  if (transport$mode == "replay") {
    stop(
      "no recorded interaction for ",
      rr$method,
      " ",
      rr$url,
      "\n  cassette: ",
      cassette_file(transport$dir, transport$name),
      "\n  record it first with mode = \"auto\"",
      call. = FALSE
    )
  }

  resp <- zu_transport_perform(transport$transport, req)
  # §65.4: a streamed response is read to its end before it is recorded, or
  # the cassette would hold an empty body that every replay returned
  # silently (review #143). The caller then reads it from memory, as from a
  # replay; zu_perform() gives it the cursor.
  if (!is.null(resp$stream)) {
    resp <- drain_stream(resp)
  }
  entry <- list(
    key = key,
    request = rr,
    response = cassette_response(resp),
    recorded_at = as.character(Sys.time())
  )
  if (hit > 0L) {
    tape[[hit]] <- entry
  } else {
    tape[[length(tape) + 1L]] <- entry
  }
  cassette_write(transport$dir, transport$name, tape)
  resp
}

drain_stream <- function(resp) {
  pieces <- list()
  repeat {
    p <- zu_resp_read(resp, 1024^2)
    if (!length(p)) {
      break
    }
    pieces[[length(pieces) + 1L]] <- p
  }
  resp$trailers <- zu_resp_trailers(resp)
  resp$body <- if (length(pieces)) do.call(c, pieces) else raw()
  resp$stream <- NULL
  resp
}

#' Inspect or delete a cassette
#'
#' @section Lifecycle:
#' Experimental (D-65). The testing tools are exported so that package tests can
#' run without a network, and may still change before 1.0; the request
#' functions, response accessors and conditions are the stable API.
#'
#' @param dir,name The cassette's directory and name, as given to
#'   [zu_cassette_transport()].
#' @return `zu_cassette_interactions()` a list of recorded interactions, each
#'   with `request`, `response` and `recorded_at`, all already redacted;
#'   `zu_cassette_clear()` `TRUE` if a file was removed, invisibly.
#' @seealso [zu_cassette_transport()]
#' @export
#' @examples
#' zu_cassette_interactions(tempdir(), "no-such-cassette")
zu_cassette_interactions <- function(
  dir = file.path(tempdir(), "zuhttp-cassettes"),
  name = "default"
) {
  lapply(cassette_read(dir, name), function(i) {
    i[c("request", "response", "recorded_at")]
  })
}

#' @rdname zu_cassette_interactions
#' @export
zu_cassette_clear <- function(
  dir = file.path(tempdir(), "zuhttp-cassettes"),
  name = "default"
) {
  f <- cassette_file(dir, name)
  invisible(file.exists(f) && file.remove(f))
}
