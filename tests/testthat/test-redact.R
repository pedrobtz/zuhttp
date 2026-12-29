# §42 secret redaction, including the §42.4 canary regression test.

test_that("userinfo is removed from a URL entirely", {
  expect_identical(
    zu_redact_url("https://user:pw@api.example.com/v1/x"),
    "https://api.example.com/v1/x"
  )
  # Even a bare username: it identifies an account on its own (§42.1).
  expect_identical(
    zu_redact_url("https://someone@api.example.com/x"),
    "https://api.example.com/x"
  )
})

test_that("secret query parameters are replaced, others preserved", {
  expect_identical(
    zu_redact_url("https://h/v1?page=2&api_key=SECRET&sort=asc"),
    "https://h/v1?page=2&api_key=<redacted>&sort=asc"
  )
})

test_that("a redacted value is never a truncated prefix (§42.1)", {
  # A prefix is enough to confirm a guess.
  out <- zu_redact_url("https://h/?access_token=abcdefghijklmnopqrstuvwxyz")
  expect_false(grepl("abc", out, fixed = TRUE))
  expect_match(out, "<redacted>", fixed = TRUE)
})

test_that("redaction is vectorised and preserves NA", {
  out <- zu_redact_url(c("https://u:p@a/", NA, "https://b/?sig=X"))
  expect_length(out, 3L)
  expect_identical(out[[1]], "https://a/")
  expect_true(is.na(out[[2]]))
  expect_identical(out[[3]], "https://b/?sig=<redacted>")
})

test_that("arbitrary text is never mangled by redaction", {
  # The scheme is anchored. Scanning for "://" anywhere treated this as
  # scheme + authority and deleted " with u:p@" from the middle; silently
  # removing text from a diagnostic is worse than not redacting it.
  txt <- "not a url at all :// with u:p@h"
  expect_identical(zu_redact_url(txt), txt)
  expect_identical(zu_redact_url("1http://u:p@h/"), "1http://u:p@h/")
})

test_that("a credential nested in a query value is a documented gap", {
  old <- getOption("zuhttp.redact_params")
  on.exit(options(zuhttp.redact_params = old), add = TRUE)

  u <- "https://h/cb?next=http://u:pw@evil.example/"
  # Not descended into, by design -- see §42.1.
  expect_match(zu_redact_url(u), "u:pw", fixed = TRUE)
  # The mitigation is naming the parameter.
  zu_redact_params("next")
  expect_false(grepl("u:pw", zu_redact_url(u), fixed = TRUE))
})

test_that("a URL that does not parse is still redacted", {
  # The malformed URL is exactly the one an error message is about.
  out <- zu_redact_url("https://user:pw@h:99999999/][?api_key=S")
  expect_false(grepl("pw", out, fixed = TRUE))
  expect_false(grepl("user", out, fixed = TRUE))
})

test_that("redacting an already-redacted URL is stable", {
  # record.R redacts a response URL the engine has already redacted (§42.2),
  # so a second pass has to be a no-op. It is, and nothing said so — a
  # redactor that re-escaped its own marker would corrupt every cassette.
  u <- "https://user:pw@h/x?access_token=SECRET&page=2"
  once <- zu_redact_url(u)
  expect_false(grepl("SECRET", once, fixed = TRUE))
  expect_false(grepl("pw", once, fixed = TRUE))
  expect_identical(zu_redact_url(once), once)
})

test_that("the default header list matches §42.1", {
  expect_true(all(zu_is_secret_header(c(
    "Authorization",
    "proxy-authorization",
    "Cookie",
    "Set-Cookie",
    "X-Api-Key",
    "X-Auth-Token"
  ))))
  expect_false(any(zu_is_secret_header(c(
    "Accept",
    "Content-Type",
    "X-Request-Id"
  ))))
})

test_that("extra names add to the defaults and cannot remove them", {
  old <- getOption("zuhttp.redact_headers")
  on.exit(options(zuhttp.redact_headers = old), add = TRUE)

  zu_redact_headers("X-Corp-Secret")
  expect_true(zu_is_secret_header("X-Corp-Secret"))
  expect_true(zu_is_secret_header("Authorization"))
})

test_that("extra query parameters are honoured", {
  old <- getOption("zuhttp.redact_params")
  on.exit(options(zuhttp.redact_params = old), add = TRUE)

  zu_redact_params("session_id")
  expect_true(zu_is_secret_param("session_id"))
  # Exact names only: a parameter that merely contains a secret name is not
  # one, or every `page_token` cursor would be hidden from the person paging.
  expect_identical(
    zu_is_secret_param(c("token", "page_token", "api_key", "page")),
    c(TRUE, FALSE, TRUE, FALSE)
  )
  expect_identical(
    zu_redact_url("https://h/?session_id=abc&x=1"),
    "https://h/?session_id=<redacted>&x=1"
  )
})

test_that("header display redaction does not mutate the original", {
  # §42.3: redaction is a property of the formatting layer. A redacted request
  # must still be executable.
  h <- c(Authorization = "Bearer TOPSECRET", Accept = "application/json")
  shown <- zu_redact_headers_for_display(h)

  expect_identical(unname(shown[["Authorization"]]), "<redacted>")
  expect_identical(unname(shown[["Accept"]]), "application/json")
  # The original is untouched and still usable.
  expect_identical(unname(h[["Authorization"]]), "Bearer TOPSECRET")
})

test_that("form bodies are redacted with the same policy", {
  expect_identical(
    zu_redact_form("user=alice&api_key=SECRET&scope=read"),
    "user=alice&api_key=<redacted>&scope=read"
  )
})

# ---------------------------------------------------------------------------
# §42.4 — the canary test.
#
# "a test that greps the full output of a verbose request, an error condition,
#  a printed request, and a recording for a canary credential string. This is
#  a regression class that reappears every time a new output path is added."
#
# The transport does not exist yet, so the request/recording egresses are
# marked with skip() rather than silently omitted — an incomplete canary that
# LOOKS complete is worse than one that says what it does not cover.
# ---------------------------------------------------------------------------

test_that("the canary does not leak through a condition object (§42.4)", {
  e <- tryCatch(
    stop(zu_condition(
      "zu_connect_error",
      "could not connect",
      url = paste0("https://user:", CANARY, "@h/x?api_key=", CANARY)
    )),
    condition = function(e) e
  )
  expect_no_canary(e, "condition payload")
  expect_false(grepl(CANARY, conditionMessage(e), fixed = TRUE))
  expect_false(grepl(CANARY, e$url, fixed = TRUE))
})

test_that("the canary does not leak through displayed headers (§42.4)", {
  h <- c(Authorization = paste("Bearer", CANARY), Accept = "*/*")
  shown <- zu_redact_headers_for_display(h)
  expect_false(any(grepl(CANARY, shown, fixed = TRUE)))
})

test_that("the canary does not leak through a redacted URL or form (§42.4)", {
  expect_false(grepl(
    CANARY,
    zu_redact_url(
      paste0("https://u:", CANARY, "@h/x?access_token=", CANARY)
    ),
    fixed = TRUE
  ))
  expect_false(grepl(
    CANARY,
    zu_redact_form(
      paste0("api_key=", CANARY, "&x=1")
    ),
    fixed = TRUE
  ))
})

test_that("the canary does not leak through a printed request (§42.4)", {
  req <- zu_request(
    "POST",
    paste0("https://api.example.com/x?api_key=", CANARY)
  )
  req <- zu_headers(req, Authorization = paste("Bearer", CANARY))
  req <- zu_body_form(
    req,
    list(client_secret = CANARY, grant_type = "client_credentials")
  )

  # PRINTED, not stored: §42.3 requires the live request to keep the real
  # credential, or a redacted request would no longer be executable. What must
  # never carry it is the display.
  printed <- paste(utils::capture.output(print(req)), collapse = "\n")
  expect_false(grepl(CANARY, printed, fixed = TRUE))
  expect_true(grepl(CANARY, req$headers[["Authorization"]], fixed = TRUE))

  # The body arm above is VACUOUS on its own and was so until S14: print()
  # renders "Body: form, 63 bytes" and never the bytes, so the canary could
  # not have appeared whether or not zu_redact_form() worked. Assert against
  # something that really renders the body — otherwise this test claims
  # coverage of an egress it does not touch (§50, "verify non-vacuously").
  expect_false(grepl(CANARY, zu_redact_form(rawToChar(req$body)), fixed = TRUE))
  expect_true(grepl(CANARY, rawToChar(req$body), fixed = TRUE))

  # And through a printed response, and the request a condition carries.
  api <- zu_client(
    headers = c(Authorization = paste("Bearer", CANARY)),
    transport = zu_mock_transport(function(r) zu_response(500L))
  )
  e <- tryCatch(
    zu_get(paste0("https://h/x?api_key=", CANARY), client = api),
    zu_error = function(e) e
  )
  expect_no_canary(e, "condition payload from a failed request")
  expect_no_canary(e$request, "the request stored on a condition")
  expect_no_canary(e$response, "the response stored on a condition")
})

test_that("the canary does not reach a cassette on disk (§37, §42.4)", {
  # The egress that matters most, because it is the only one that outlives the
  # session: a cassette gets committed. The byte-level scan is the assertion —
  # inspecting the parsed interaction would only prove the accessors redact,
  # not that the FILE is clean.
  dir <- file.path(tempdir(), "zu-canary-cassette")
  on.exit(unlink(dir, recursive = TRUE), add = TRUE)
  unlink(dir, recursive = TRUE)

  live <- zu_mock_transport(function(req) {
    zu_response(
      200L,
      headers = c("Set-Cookie" = paste0("s=", CANARY)),
      body = "ok"
    )
  })
  api <- zu_client(
    headers = c(Authorization = paste("Bearer", CANARY)),
    transport = zu_cassette_transport(dir, "canary", transport = live)
  )
  req <- zu_body_form(
    zu_request("POST", paste0("https://h/x?api_key=", CANARY)),
    list(password = CANARY, client_secret = CANARY, page = "2")
  )
  expect_identical(zu_resp_status(zu_perform(req, client = api)), 200L)

  f <- file.path(dir, "canary.rds")
  expect_true(file.exists(f))
  # Searched as BYTES. The cassette is written uncompressed precisely so that
  # this scan means something; a compressed file would hide a plaintext
  # credential from it and the test would pass while the leak stood.
  expect_false(raw_contains(readBin(f, "raw", file.size(f)), CANARY))

  # ...and the interaction is still usable, i.e. redaction did not simply
  # destroy the cassette.
  rec <- zu_cassette_interactions(dir, "canary")
  expect_length(rec, 1L)
  expect_match(rec[[1]]$request$url, "api_key=<redacted>", fixed = TRUE)
  expect_identical(
    unname(rec[[1]]$request$headers[["Authorization"]]),
    "<redacted>"
  )
  expect_match(rawToChar(rec[[1]]$request$body), "page=2", fixed = TRUE)
})

test_that("cloud signing credentials reach no egress (#368, §42.4)", {
  # A presigned URL works for whoever holds it, and a session token is a
  # secret by itself. Every egress of §42.2 is searched for each name.
  params <- c(
    "X-Amz-Signature",
    "X-Amz-Credential",
    "X-Amz-Security-Token",
    "X-Amz-S3session-Token",
    "X-Goog-Signature",
    "X-Goog-Credential"
  )
  headers <- c(
    "x-amz-security-token",
    "x-amz-s3session-token",
    "x-amz-server-side-encryption-customer-key",
    "x-amz-copy-source-server-side-encryption-customer-key",
    "x-goog-encryption-key",
    "x-goog-copy-source-encryption-key",
    "x-ms-encryption-key",
    "x-ms-copy-source-authorization"
  )
  check_egress <- function(name, url, header) {
    dir <- withr::local_tempdir()
    seen <- NULL
    live <- zu_mock_transport(function(r) zu_response(500L))
    cli <- zu_client(
      transport = zu_cassette_transport(dir, "cloud", transport = live),
      hooks = zu_hooks(before_request = function(p) seen <<- p)
    )
    req <- zu_headers(zu_request("GET", url), header)
    printed <- utils::capture.output(print(req))
    expect_false(any(grepl(CANARY, printed, fixed = TRUE)), info = name)
    expect_true(any(grepl("<redacted>", printed, fixed = TRUE)), info = name)

    e <- tryCatch(zu_perform(req, client = cli), zu_error = function(e) e)
    expect_s3_class(e, "zu_error")
    expect_no_canary(e, paste("a condition with", name))
    expect_no_canary(seen, paste("a hook payload with", name))

    f <- file.path(dir, "cloud.rds")
    expect_true(file.exists(f))
    bytes <- readBin(f, "raw", file.size(f))
    expect_false(raw_contains(bytes, CANARY), info = name)
    # The scan means something only if the request was recorded.
    expect_true(raw_contains(bytes, name), info = name)
  }
  for (p in params) {
    url <- paste0("https://h/k?", p, "=", CANARY, "&X-Amz-Expires=60")
    expect_identical(
      zu_redact_url(url),
      paste0("https://h/k?", p, "=<redacted>&X-Amz-Expires=60")
    )
    check_egress(p, url, c(Accept = "*/*"))
  }
  for (h in headers) {
    check_egress(h, "https://h/k", stats::setNames(CANARY, h))
  }
})

test_that("a secret in a header whose value is a URL reaches no egress (#370, §42.4)", {
  # The header's name is not secret; the URL it holds is. Request and response
  # headers alike, whatever the header is called.
  values <- c(
    "https://s.example/k?sig=%s&se=2027",
    "/k?token=%s",
    "https://user:%s@s.example/k",
    "https://app.example/cb#access_token=%s&state=9",
    "<https://s.example/k?p=2&sig=%s>; rel=\"next\"",
    "0; url=https://s.example/k?token=%s"
  )
  for (v in sprintf(values, CANARY)) {
    dir <- withr::local_tempdir()
    seen <- list()
    cli <- zu_client(
      transport = zu_cassette_transport(
        dir,
        "url",
        transport = zu_mock_transport(function(r) {
          zu_response(500L, headers = c(Location = v, "X-Any" = v))
        })
      ),
      hooks = zu_hooks(
        before_request = function(p) seen$before <<- p,
        after_response = function(p) seen$after <<- p
      )
    )
    req <- zu_headers(
      zu_request("GET", "https://h/k"),
      Referer = v,
      "x-ms-copy-source" = v
    )
    expect_no_canary(utils::capture.output(print(req)), "a printed request")
    e <- tryCatch(zu_perform(req, client = cli), zu_error = function(e) e)
    expect_s3_class(e, "zu_error")
    expect_no_canary(e, "a condition")
    expect_length(seen, 2L)
    expect_no_canary(seen, "the hook payloads")

    f <- file.path(dir, "url.rds")
    bytes <- readBin(f, "raw", file.size(f))
    expect_false(raw_contains(bytes, CANARY))
    expect_true(raw_contains(bytes, "x-ms-copy-source"))

    # §42.3: the live request and response keep the real value.
    expect_identical(req$headers[["Referer"]], v)
    resp <- zu_response(302L, headers = c(Location = v))
    expect_no_canary(utils::capture.output(print(resp)), "a printed response")
    expect_identical(zu_resp_header(resp, "location"), v)
  }
})

test_that("every URL in a header value is redacted (#381)", {
  shown <- function(v) unname(zu_redact_headers_for_display(c(Link = v)))
  s <- CANARY
  cases <- list(
    c(
      "<https://h/k?page=2>; rel=\"next\", <https://h/k?sig=%s&p=9>; rel=\"last\"",
      "<https://h/k?page=2>; rel=\"next\", <https://h/k?sig=<redacted>&p=9>; rel=\"last\""
    ),
    c(
      "</k?page=2>; rel=next, </k?sig=%s&p=9>; rel=last",
      "</k?page=2>; rel=next, </k?sig=<redacted>&p=9>; rel=last"
    ),
    c(
      "https://h/a?p=1, https://h/b?token=%s",
      "https://h/a?p=1, https://h/b?token=<redacted>"
    ),
    c(
      "https://h/a?p=1,https://h/b?token=%s",
      "https://h/a?p=1,https://h/b?token=<redacted>"
    ),
    c(
      "https://h/a?p=1 https://h/b#token=%s",
      "https://h/a?p=1 https://h/b#token=<redacted>"
    ),
    # Userinfo, which is found only at the start of a URL.
    c("<https://u:%s@h/k>; rel=next", "<https://h/k>; rel=next"),
    c("<//u:%s@h/k>; rel=next", "<//h/k>; rel=next"),
    c("0; url=https://u:%s@h/", "0; url=https://h/"),
    c("0; url='https://u:%s@h/'", "0; url='https://h/'"),
    c(
      "caf\u00e9 https://h/a?p=1 https://h/b?token=%s",
      "caf\u00e9 https://h/a?p=1 https://h/b?token=<redacted>"
    )
  )
  for (x in cases) {
    out <- shown(sprintf(x[[1]], s))
    expect_identical(out, x[[2]])
    expect_identical(shown(out), out) # a cassette is redacted once more
  }
  # A URL that is itself the secret goes with it.
  for (v in c("https://h/?token=https://%s", "https://h/?token=a,https://%s")) {
    expect_identical(shown(sprintf(v, s)), "https://h/?token=<redacted>")
  }
  # A latin1 value is cut in the right places.
  v <- "caf\xe9 https://h/a?p=1, https://h/b?token=S"
  Encoding(v) <- "latin1"
  expect_identical(
    shown(v),
    "caf\u00e9 https://h/a?p=1, https://h/b?token=<redacted>"
  )
})

test_that("a form too large to redact is hidden without copying it (#382)", {
  # The redactor takes 1 MiB; a longer form becomes the marker.
  form <- function(n) c(charToRaw("password=S&a="), rep(as.raw(0x61), n - 13L))
  hidden <- charToRaw("<redacted>")
  limit <- 1048576L
  for (n in c(limit - 1L, limit)) {
    out <- rawToChar(redact_form_bytes(form(n)))
    expect_identical(substr(out, 1, 22), "password=<redacted>&a=")
    expect_identical(nchar(out), n + 9L)
  }
  expect_identical(redact_form_bytes(form(limit + 1L)), hidden)

  skip_if_not(capabilities("profmem"))
  big <- form(50L * limit)
  log <- withr::local_tempfile()
  utils::Rprofmem(log, threshold = limit)
  out <- redact_form_bytes(big)
  utils::Rprofmem(NULL)
  expect_identical(out, hidden)
  expect_identical(readLines(log), character())
})

test_that("trailers are redacted in hook payloads and conditions (#383)", {
  seen <- NULL
  api <- zu_client(
    transport = zu_mock_transport(function(r) {
      zu_response(
        500L,
        trailers = c("x-amz-security-token" = CANARY, "x-n" = "1")
      )
    }),
    hooks = zu_hooks(after_response = function(p) seen <<- p)
  )
  e <- tryCatch(zu_get("https://h/", client = api), zu_error = identity)
  expect_identical(
    e$response$trailers,
    c("x-amz-security-token" = "<redacted>", "x-n" = "1")
  )
  expect_no_canary(e, "a condition")
  expect_identical(seen$response$trailers[["x-n"]], "1")
  expect_no_canary(seen, "a hook payload")
  # The caller's own response keeps them (§42.3).
  r <- zu_get("https://h/", client = api, check = FALSE)
  expect_identical(zu_resp_trailers(r)[["x-amz-security-token"]], CANARY)
})

test_that("header values that are not secret URLs are displayed unchanged (#370)", {
  latin <- "caf\xe9"
  Encoding(latin) <- "latin1"
  h <- c(
    Location = "https://h/a?page=2#section-2",
    "Content-Type" = "text/html; charset=utf-8",
    ETag = "\"a?b=c\"",
    "X-Latin" = latin,
    "X-Missing" = NA
  )
  expect_identical(zu_redact_headers_for_display(h), h)
  expect_identical(zu_redact_headers_for_display(as.list(h)), as.list(h))
  # Assigning NULL to a list element would drop it, and the name after it.
  l <- list(A = NULL, Location = "/k?sig=S", B = 1L)
  expect_identical(
    zu_redact_headers_for_display(l),
    list(A = NULL, Location = "/k?sig=<redacted>", B = 1L)
  )
})

test_that("a header value of undeclared bytes is hidden whole, not raised over (#370)", {
  # The URL redactor cannot translate it, and an error here would replace the
  # condition being built (review #180).
  v <- "https://h/\xff?sig=S"
  Encoding(v) <- "bytes"
  plain <- "caf\xff"
  Encoding(plain) <- "bytes"
  shown <- zu_redact_headers_for_display(c(Location = v, "X-Plain" = plain))
  expect_identical(shown[["Location"]], "<redacted>")
  expect_identical(shown[["X-Plain"]], plain)
})

test_that("the canary does not reach a hook payload (§35.3, §42.4)", {
  # §35.3: "All hook payloads pass through the redaction filter in §42 before
  # the handler sees them." A trace handler that logs request headers must not
  # be the mechanism by which a bearer token reaches a log file — which is the
  # whole point, since logging is exactly what hooks are for.
  seen <- list()
  cli <- zu_client(
    headers = c(Authorization = paste("Bearer", CANARY)),
    transport = zu_mock_transport(function(r) zu_response(200L)),
    hooks = zu_hooks(
      before_request = function(p) seen$before <<- p,
      after_response = function(p) seen$after <<- p
    )
  )
  invisible(zu_get(paste0("https://h/x?api_key=", CANARY), client = cli))

  expect_length(seen, 2L)
  expect_no_canary(seen$before, "the before_request hook payload")
  expect_no_canary(seen$after, "the after_response hook payload")
})

test_that("the canary does not reach a hook payload through a form body (§35.3, §42.2)", {
  # The hook walker redacted the URL and headers and passed the body through,
  # so a before_request hook that logged p$request$body logged the password.
  # Content-Type is overridden on purpose: the printing walker decided "form"
  # from the builder's mark and the cassette walker from the header, and
  # there is now one rule for both (is_form_body()).
  seen <- list()
  cli <- zu_client(
    transport = zu_mock_transport(function(r) zu_response(503L)),
    retry = zu_retry(attempts = 2L, base = 0.001, jitter = FALSE),
    hooks = zu_hooks(
      before_request = function(p) seen$before <<- p,
      before_retry = function(p) seen$retry <<- p,
      after_response = function(p) seen$after <<- p
    )
  )
  for (ct in c(NA, "application/x-www-form-urlencoded; charset=UTF-8")) {
    seen <- list()
    req <- zu_body_form(
      zu_request("PUT", "https://h/login"),
      list(user = "me", password = CANARY)
    )
    if (!is.na(ct)) {
      req <- zu_headers(req, "Content-Type" = ct)
    }
    invisible(zu_perform(req, client = zu_client_update(cli, check = FALSE)))
    expect_length(seen, 3L)
    expect_no_canary(seen$before, "the before_request payload's form body")
    expect_no_canary(seen$retry, "the before_retry payload's form body")
    expect_no_canary(seen$after, "the after_response payload's form body")
    # redacted, not dropped: the non-secret field is still there to log
    expect_match(rawToChar(seen$before$request$body), "user=me", fixed = TRUE)
  }
})

test_that("the canary does not reach zu_info() (§39, §42.2)", {
  # zu_info() exists to be pasted into bug reports, which makes it one of the
  # likelier places for a credential to escape — and a proxy URL routinely
  # carries one.
  saved <- Sys.getenv("http_proxy", unset = NA)
  on.exit(
    if (is.na(saved)) {
      Sys.unsetenv("http_proxy")
    } else {
      Sys.setenv(http_proxy = saved)
    },
    add = TRUE
  )
  Sys.setenv(http_proxy = paste0("http://user:", CANARY, "@corp:3128"))

  i <- zu_info()
  expect_no_canary(i, "zu_info()")
  expect_false(any(grepl(CANARY, capture.output(print(i)), fixed = TRUE)))
})

test_that("the canary does not leak through the message of a URL that does not parse (§42.2)", {
  # The native path, not the helper: the engine put the raw URL into its
  # message, and redacting the separate `url` field did not touch it.
  for (u in c(
    paste0("http://example.test:bad/?token=", CANARY),
    paste0("http://u:", CANARY, "@example.test:bad/")
  )) {
    e <- tryCatch(zu_get(u, proxy = FALSE), error = function(e) e)
    expect_s3_class(e, "zu_url_error")
    expect_no_canary(e, paste("a malformed URL's condition:", u))
    expect_false(grepl(CANARY, conditionMessage(e), fixed = TRUE))
  }
})

test_that("a percent-encoded secret name is redacted like the plain one (§42.1)", {
  expect_no_canary(
    zu_redact_url(paste0("https://h/?%74oken=", CANARY)),
    "an encoded token"
  )
  expect_no_canary(
    zu_redact_url(paste0("https://h/?%61PI_KEY=", CANARY)),
    "an encoded api_key"
  )
  expect_no_canary(
    zu_redact_form(paste0("%70assword=", CANARY)),
    "an encoded password"
  )
  # The spelling is kept; only the value goes.
  expect_identical(
    zu_redact_url("https://h/?%74oken=x&a=1"),
    "https://h/?%74oken=<redacted>&a=1"
  )
})

test_that("the canary does not leak through a configured proxy URL (§42.1, §42.2)", {
  # The proxy is a policy value like `timeout`, so every egress that shows
  # policy showed it verbatim: a printed client, a printed request, the
  # request a condition carries and a hook payload. Both spellings the engine
  # accepts are covered; the schemeless one is what zu_redact_url() alone
  # misses, since without "://" it cannot tell userinfo from a path.
  for (px in c(
    paste0("http://u:", CANARY, "@corp:3128"),
    paste0("u:", CANARY, "@corp:3128")
  )) {
    seen <- list()
    cli <- zu_client(
      proxy = px,
      transport = zu_mock_transport(function(r) zu_response(500L)),
      hooks = zu_hooks(
        before_request = function(p) seen$before <<- p,
        after_response = function(p) seen$after <<- p
      )
    )
    expect_false(
      any(grepl(CANARY, capture.output(print(cli)), fixed = TRUE)),
      info = paste("printed client,", px)
    )

    # Set on the client (resolved) and on the request (policy): both travel.
    e1 <- tryCatch(zu_get("https://h/x", client = cli), zu_error = function(e) {
      e
    })
    e2 <- tryCatch(
      zu_get("https://h/x", proxy = px, client = cli),
      zu_error = function(e) e
    )
    expect_s3_class(e1, "zu_http_server_error")
    expect_no_canary(e1, "a condition from a client with a proxy")
    expect_no_canary(e2, "a condition from a request with a proxy")
    expect_no_canary(seen$before, "the before_request hook payload")
    expect_no_canary(seen$after, "the after_response hook payload")

    old <- zu_set_default_client(cli)
    expect_no_canary(zu_info()$default_client, "zu_info()'s default client")
    zu_set_default_client(old)

    # Redaction is for display: the client still holds what it will dial.
    expect_identical(cli$proxy, px)
  }
})

test_that("the canary does not reach verbose output (§42.2, §42.4)", {
  # The last egress in §42.2's table, and the one §42.4 names first. It is
  # covered structurally rather than carefully: zu_verbose() is built on §35.3
  # hooks, whose payloads are redacted before any handler runs, so the trace
  # never receives a credential to print. This asserts the consequence.
  out <- textConnection("trace", "w", local = TRUE)
  on.exit(try(close(out), silent = TRUE), add = TRUE)

  cli <- zu_client(
    headers = c(Authorization = paste("Bearer", CANARY)),
    hooks = zu_verbose(to = out),
    transport = zu_mock_transport(function(r) {
      zu_response(200L, c("Set-Cookie" = paste0("s=", CANARY)), "ok")
    })
  )
  invisible(zu_get(paste0("https://h/x?api_key=", CANARY), client = cli))
  close(out)

  expect_gt(length(trace), 0L) # something was actually traced
  expect_false(any(grepl(CANARY, trace, fixed = TRUE)))
  # ...and the trace is still useful: the request line and the header NAME
  # survive, only the value goes.
  expect_true(any(grepl("GET https://h/x", trace, fixed = TRUE)))
  expect_true(any(grepl("Authorization: <redacted>", trace, fixed = TRUE)))
})

test_that("the canary does not reach a §35.3 trace (§42.2, §42.4)", {
  # The arm the verbose test above could not provide. That one runs over a
  # mock transport, where there is no engine and so no §35.3 trace at all —
  # so it passed while `trace = TRUE` printed the request URL, userinfo and
  # secret parameters included, straight to the log. A trace is an egress in
  # §42.2's table and had no redaction step until the policy was plumbed into
  # the engine.
  #
  # This drives the real engine against a loopback origin, so both URL-bearing
  # events are exercised: request.start from the URL the caller passed, and
  # redirect.followed from the one the engine resolved.
  with_redirect_origin(
    function(start, target) {
      out <- textConnection("trace", "w", local = TRUE)
      on.exit(try(close(out), silent = TRUE), add = TRUE)

      r <- zu_get(
        paste0(start, "?access_token=", CANARY),
        trace = TRUE,
        redirects = 1,
        check = FALSE,
        timeout = 20,
        client = zu_client(hooks = zu_verbose(to = out), pool = NULL)
      )
      close(out)

      tr <- zu_resp_trace(r)
      expect_true("request.start" %in% tr$event)
      expect_true("redirect.followed" %in% tr$event) # both paths really ran
      expect_no_canary(tr, "the §35.3 trace")
      expect_false(any(grepl(CANARY, trace, fixed = TRUE)))

      # ...and the trace is still useful: the URL survives, only its secret
      # goes. Without this the arm would pass on an empty detail.
      expect_true(all(grepl(
        "access_token=<redacted>",
        tr$detail[
          tr$event %in% c("request.start", "redirect.followed")
        ],
        fixed = TRUE
      )))
    },
    target_query = paste0("?access_token=", CANARY)
  )
})

test_that("the canary does not reach zu_resp_url() (§42.2, §42.4)", {
  # Named in the covered vector below since S11 and never actually written.
  # The nearest arm tests zu_redact_url(), the function, not the accessor —
  # and this one would have failed: url_of() omits userinfo, so
  # "credential-free" held for half of §42.1 while a ?access_token= came
  # straight back out of the response.
  with_redirect_origin(
    function(start, target) {
      r <- zu_get(
        paste0(start, "?access_token=", CANARY),
        trace = TRUE,
        redirects = 1,
        check = FALSE,
        timeout = 20,
        client = zu_client(pool = NULL)
      )
      u <- zu_resp_url(r)
      tr <- zu_resp_trace(r)

      expect_no_canary(u, "zu_resp_url()")
      # ...on a URL that is otherwise intact, or an empty string would pass.
      expect_true(grepl("access_token=<redacted>", u, fixed = TRUE))
      expect_true(grepl("/final", u, fixed = TRUE))

      # The final URL and the event that recorded arriving at it are the same
      # string, secret and all. They share a builder in C, and this is what
      # keeps the two renderings from drifting now that both are redacted.
      expect_identical(u, tr$detail[tr$event == "redirect.followed"][[1]])
    },
    target_query = paste0("?access_token=", CANARY)
  )
})

test_that("the canary does not survive in a serialised response (#359, §42.2)", {
  # Printing a response redacted the request it answers; saving the response,
  # or sending it to a parallel worker, wrote that request's credentials out.
  rec <- new.env()
  api <- canary_client(null_transport(rec))
  req <- canary_request()
  for (stream in c(FALSE, TRUE)) {
    rec$req <- NULL
    r <- zu_perform(req, client = api, stream = stream)
    expect_every_canary(rec$req, "the mock transport")
    expect_no_canary_bytes(r, paste("a mock response, stream =", stream))

    # Redacted, not dropped: what was asked for is still there to read.
    kept <- r$request
    expect_s3_class(kept, "zu_request")
    expect_identical(kept$method, "POST")
    expect_identical(kept$headers[["Authorization"]], "<redacted>")
    expect_match(kept$url, "access_token=<redacted>", fixed = TRUE)
    expect_match(rawToChar(kept$body), "user=me", fixed = TRUE)
    expect_identical(kept$resolved$proxy, "http://proxy.test:3128")
    expect_identical(kept$resolved$timeout, 20)
  }

  # A proxy set on the request is held twice, in its policy and resolved.
  px <- paste0("u:", canary_at("proxy"), "@proxy.test:3128")
  r <- zu_get("http://origin.test/", proxy = px, client = api)
  expect_identical(rec$req$resolved$proxy, px)
  expect_no_canary_bytes(r, "a response to a request with its own proxy")

  # The caller's request is untouched (§42.3), so it can be performed again.
  expect_identical(req, canary_request())
})

test_that("the canary does not survive in a serialised response from a cassette (#359)", {
  dir <- cassette_dir()
  on.exit(unlink(dir, recursive = TRUE), add = TRUE)
  rec <- new.env()
  recording <- zu_cassette_transport(dir, "c", transport = null_transport(rec))
  replaying <- zu_cassette_transport(dir, "c", mode = "replay")
  for (stream in c(FALSE, TRUE)) {
    r <- zu_perform(
      canary_request(),
      client = canary_client(recording),
      stream = stream
    )
    expect_no_canary_bytes(r, "a recorded response")
    r <- zu_perform(
      canary_request(),
      client = canary_client(replaying),
      stream = stream
    )
    expect_true(r$replayed)
    expect_no_canary_bytes(r, "a replayed response")
  }
  expect_every_canary(rec$req, "the transport being recorded")
})

test_that("the canary does not survive in a serialised response from a server (#359)", {
  # The raw server stands in for the proxy, so one recorded request shows
  # every credential on the wire.
  ok <- crlf(
    "HTTP/1.1 200 OK",
    "Content-Length: 5",
    "Connection: close",
    "",
    "hello"
  )
  with_raw_server_seq(ok, function(srv) {
    api <- canary_client(
      zuhttp:::zu_native_transport(),
      proxy = sub("^http://", "", srv$url)
    )
    whole <- zu_perform(zu_req_trace(canary_request()), client = api)
    expect_identical(zu_resp_text(whole), "hello")
    expect_true(zu_resp_connection(whole)$proxy_used)
    expect_no_canary_bytes(whole, "a buffered response")

    streamed <- zu_perform(canary_request(), client = api, stream = TRUE)
    expect_no_canary_bytes(streamed, "a streamed response, unread")
    expect_identical(rawToChar(zu_resp_read(streamed)), "hello")
    expect_length(zu_resp_read(streamed), 0L)
    expect_no_canary_bytes(streamed, "a streamed response, read")

    seen <- srv$seen()
    expect_length(seen, 2L)
    on_the_wire <- c(
      canary_at(setdiff(CANARY_PLACES, "proxy")),
      CANARY_PROXY_BASIC
    )
    for (request in seen) {
      for (needle in on_the_wire) {
        expect_true(raw_contains(request, needle), info = needle)
      }
    }
  })
})

test_that("userinfo in a URL is refused, so no response can keep it (#359, D-110)", {
  rec <- new.env()
  api <- zu_client(transport = null_transport(rec))
  url <- paste0("https://u:", CANARY, "@h.test/")
  e <- tryCatch(zu_get(url, client = api), error = identity)
  expect_s3_class(e, "zu_url_error")
  expect_null(rec$req) # nothing was sent
  expect_no_canary_bytes(e, "the refusal")
})

test_that("a request without a credential is kept as it was sent (#359)", {
  rec <- new.env()
  req <- zu_request("PUT", "https://h.test/a%20b?q=%C3%A9&page=2#top")
  req <- zu_headers(zu_body_json(req, list(a = 1)), Accept = "text/*; q=0.5")
  r <- zu_perform(req, client = zu_client(transport = null_transport(rec)))
  sent <- rec$req
  # What the transport alone is given.
  sent[c("pool", "attempt", "attempt_budget")] <- NULL
  expect_identical(r$request, sent)
})

test_that("the response's own fields stay as the server sent them (#359, §42.3)", {
  api <- zu_client(
    headers = c(Authorization = paste("Bearer", CANARY)),
    transport = zu_mock_transport(function(req) {
      zu_response(200L, c("Set-Cookie" = "s=live"), url = "https://h/?token=t")
    })
  )
  r <- zu_get("https://h/", client = api)
  expect_identical(zu_resp_header(r, "set-cookie"), "s=live")
  expect_identical(r$url, "https://h/?token=t")
  expect_no_canary_bytes(r, "a response with secrets of its own")
})

test_that("a Content-Type of undeclared bytes does not fail a request that was sent (#359)", {
  # Every response now redacts its request, so an error in the redactor would
  # replace the answer to a request the server has already acted on.
  ct <- "application/x-www-form-urlencoded; x=caf\xe9"
  declared <- ct
  Encoding(declared) <- "bytes"
  for (type in list(ct, declared)) {
    req <- zu_body_raw(
      zu_request("POST", "https://h.test/"),
      charToRaw(paste0("password=", canary_at("form-body")))
    )
    req <- zu_headers(req, "Content-Type" = type)
    r <- zu_perform(req, client = zu_client(transport = null_transport()))
    expect_identical(zu_resp_status(r), 200L)
    expect_no_canary_bytes(r, "a form body under a Content-Type of bytes")
  }
})

test_that("every §42.2 egress now has a canary arm", {
  # §42.4 calls this "a regression class that reappears every time a new
  # output path is added", so the list is checked against this file's own
  # test names rather than remembered: a new egress needs a new line here,
  # and a line here needs a test whose name says it covers that egress.
  covered <- c(
    "condition object",
    "printed request",
    "cassette on disk",
    "hook payload",
    "form body",
    "zu_info()",
    "verbose output",
    "§35.3 trace",
    "zu_resp_url()",
    "proxy URL",
    "URL that does not parse",
    "serialised response"
  )
  src <- readLines(test_path("test-redact.R"), encoding = "UTF-8")
  names <- regmatches(src, regexpr('^test_that\\("[^"]*', src))
  arms <- names[grepl("canary", names, fixed = TRUE)]
  for (egress in covered) {
    expect_true(
      any(grepl(egress, arms, fixed = TRUE)),
      info = paste("no canary arm names", egress)
    )
  }
})
