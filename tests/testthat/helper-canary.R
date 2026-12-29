# §42.4's canary: a credential string no output may ever contain, and the
# helpers that search for it. Shared by test-redact.R's arms; here so that
# each arm stands alone, in any order.

CANARY <- "hunter2-DO-NOT-LEAK"

# A byte-level search, so a scan of a file on disk cannot be defeated by an
# encoding or a locale: grepRaw() takes a raw pattern and never converts.
raw_contains <- function(haystack, needle) {
  n <- charToRaw(needle)
  length(haystack) >= length(n) &&
    length(grepRaw(n, haystack, fixed = TRUE, all = FALSE)) > 0
}

# Every string reachable from `x`, at any depth, plus the names along the way.
#
# The shallow version of this walked one level and leaned on print(), which is
# how the hook-payload arm below came to pass while redaction was disabled: a
# payload is list(request = <zu_request>, ...), the request is not atomic so
# the one-level unlist() skipped it, and print() of a zu_request redacts on
# the way out. The canary was inspecting the redacted rendering of the thing
# it was supposed to be checking. Depth is not a refinement here — without it
# the assertion does not touch the value at all.
deep_strings <- function(x) {
  if (is.function(x) || is.environment(x) || is.null(x)) {
    return(character())
  }
  if (is.raw(x)) {
    # Raw bodies may hold NULs, which rawToChar() refuses; drop them rather
    # than lose the whole vector, since a credential is never a NUL.
    return(rawToChar(x[x != as.raw(0)]))
  }
  if (is.atomic(x)) {
    return(c(names(x), as.character(x)))
  }
  if (is.list(x)) {
    return(c(names(x), unlist(lapply(x, deep_strings), use.names = FALSE)))
  }
  character()
}

expect_no_canary <- function(x, label) {
  txt <- c(utils::capture.output(print(x)), deep_strings(x))
  expect_false(
    any(grepl(CANARY, txt, fixed = TRUE)),
    info = paste("canary leaked via", label)
  )
}

# #359: a request with a credential of its own in every place §42.1 covers,
# so that a leak names the place it came from. The proxy is given as
# userinfo; `proxy` is its host and port, without a scheme.
CANARY_PLACES <- c(
  "request-header",
  "client-header",
  "client-query",
  "url-query",
  "proxy",
  "form-body"
)

canary_at <- function(place) paste0(CANARY, "-", place)

# base64("u:hunter2-DO-NOT-LEAK-proxy"), what Proxy-Authorization carries.
CANARY_PROXY_BASIC <- "dTpodW50ZXIyLURPLU5PVC1MRUFLLXByb3h5"

canary_client <- function(transport, proxy = "proxy.test:3128") {
  zu_client(
    headers = c("X-Api-Key" = canary_at("client-header")),
    query = list(api_key = canary_at("client-query")),
    proxy = paste0("http://u:", canary_at("proxy"), "@", proxy),
    timeout = 20,
    pool = NULL,
    transport = transport
  )
}

canary_request <- function() {
  req <- zu_request(
    "POST",
    paste0("http://origin.test/login?access_token=", canary_at("url-query"))
  )
  req <- zu_headers(
    req,
    Authorization = paste("Bearer", canary_at("request-header"))
  )
  zu_body_form(req, list(user = "me", password = canary_at("form-body")))
}

# The bytes saveRDS() writes and a parallel worker is sent. deep_strings()
# skips functions and environments; serialize() does not.
expect_no_canary_bytes <- function(x, label) {
  bytes <- serialize(x, NULL)
  for (needle in c(canary_at(CANARY_PLACES), CANARY_PROXY_BASIC, CANARY)) {
    expect_false(
      raw_contains(bytes, needle),
      info = paste(needle, "serialised with", label)
    )
  }
}

# The counterpart: the transport was given every real credential.
expect_every_canary <- function(req, label) {
  sent <- deep_strings(unclass(req))
  for (place in CANARY_PLACES) {
    expect_true(
      any(grepl(canary_at(place), sent, fixed = TRUE)),
      info = paste(place, "credential did not reach", label)
    )
  }
}
