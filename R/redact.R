# §42 secret redaction.
#
# The policy itself is in C (src/zuh_redact.c) so that there is ONE definition
# applied at every egress. These are the R-visible entry points.
#
# §42.3: nothing here mutates the caller's request or the one a transport is
# given. Storing "<redacted>" into either would produce a client that fails
# authentication in confusing ways. The request a response keeps is a redacted
# copy (D-114): a record of what was asked, not something to perform again.

zu_redact_opt <- function(name, default = character()) {
  v <- getOption(name, default)
  if (is.null(v)) character() else as.character(v)
}

#' Additional header names to redact
#'
#' The defaults are `Authorization`, `Proxy-Authorization`, `Cookie`,
#' `Set-Cookie`, `X-Api-Key` and `X-Auth-Token`, and the headers that carry a
#' session token, an encryption key or a copy source's authorization to a
#' cloud object store (§42.1):
#'
#' * AWS: `x-amz-security-token`, `x-amz-s3session-token`,
#'   `x-amz-server-side-encryption-customer-key` and
#'   `x-amz-copy-source-server-side-encryption-customer-key`.
#' * Google Cloud: `x-goog-encryption-key` and
#'   `x-goog-copy-source-encryption-key`.
#' * Azure: `x-ms-encryption-key` and `x-ms-copy-source-authorization`.
#'
#' A redirect to another origin drops these headers too. This adds to the
#' defaults; it cannot remove one. Each call replaces the names registered by
#' an earlier call, so pass the whole set at once.
#'
#' @param ... Header names, or a single character vector.
#' @return The character vector of extra names now registered, invisibly.
#' @export
#' @examples
#' old <- getOption("zuhttp.redact_headers")
#' zu_redact_headers("X-Session")
#' # Printed requests, traces, cassettes and conditions now hide it:
#' req <- zu_request("GET", "https://api.example.com")
#' zu_headers(req, `X-Session` = "abc123")
#' options(zuhttp.redact_headers = old)   # restore
zu_redact_headers <- function(...) {
  v <- unique(as.character(unlist(list(...), use.names = FALSE)))
  options(zuhttp.redact_headers = v)
  invisible(v)
}

#' Additional query parameter names to redact
#'
#' The defaults are `access_token`, `api_key`, `apikey`, `signature`, `sig`,
#' `client_secret`, `password`, `passwd`, `pwd`, `secret`, `token`,
#' `refresh_token`, `id_token`, `private_key`, `auth_token` and
#' `session_token`, and those of a presigned URL: `X-Amz-Signature`,
#' `X-Amz-Credential`, `X-Amz-Security-Token`, `X-Amz-S3session-Token`,
#' `X-Goog-Signature` and `X-Goog-Credential`. They are matched exactly and
#' case-insensitively (§42.1). This adds to them; it cannot remove a default.
#' Each call replaces the names registered by an earlier call, so pass the
#' whole set at once.
#'
#' @param ... Parameter names, or a single character vector.
#' @return The character vector of extra names now registered, invisibly.
#' @export
#' @examples
#' old <- getOption("zuhttp.redact_params")
#' zu_redact_params("ticket")
#' zu_redact_url("https://api.example.com/v1?ticket=ABC123&page=2")
#' options(zuhttp.redact_params = old)    # restore
zu_redact_params <- function(...) {
  v <- unique(as.character(unlist(list(...), use.names = FALSE)))
  options(zuhttp.redact_params = v)
  invisible(v)
}

#' Redact credentials from a URL
#'
#' Removes userinfo entirely and replaces the value of any secret parameter,
#' in the query or the fragment, with `<redacted>` — never with a truncated
#' prefix, which would be enough to confirm a guess (§42.1).
#'
#' Works on text rather than on a parsed URL, because a URL that failed to
#' parse is exactly the one an error message is about.
#'
#' @param url A character vector of URLs.
#' @return A character vector of the same length.
#' @export
#' @examples
#' zu_redact_url("https://user:pw@api.example.com/v1?api_key=SECRET&page=2")
zu_redact_url <- function(url) {
  extra <- zu_redact_opt("zuhttp.redact_params")
  vapply(
    as.character(url),
    function(u) {
      .Call(C_zu_redact_url, u, extra)
    },
    character(1),
    USE.NAMES = FALSE
  )
}

# §42.1 applied to a proxy setting, which is a URL and routinely carries
# userinfo. The engine also accepts a bare "user:pw@host:port", as curl does
# (zuh_proxy_parse() supplies "http://"); without a scheme the URL redactor
# cannot tell userinfo from a path, so the same default is supplied here and
# taken off again. `FALSE`, `NULL` and a reset marker are settings, not URLs,
# and pass through.
redact_proxy <- function(proxy) {
  if (!is.character(proxy) || length(proxy) != 1L || is.na(proxy)) {
    return(proxy)
  }
  if (grepl("://", proxy, fixed = TRUE)) {
    return(zu_redact_url(proxy))
  }
  sub("^http://", "", zu_redact_url(paste0("http://", proxy)))
}

# The two places a request carries a proxy: the policy the caller set on it,
# and the resolved policy zu_perform() merged in from the client.
redact_request_proxy <- function(req) {
  if (!is.null(req$policy$proxy)) {
    req$policy$proxy <- redact_proxy(req$policy$proxy)
  }
  if (!is.null(req$resolved$proxy)) {
    req$resolved$proxy <- redact_proxy(req$resolved$proxy)
  }
  req
}

# §42.2: one rule for "this body is a form", at every egress. The builder's
# mark, or the header that says so: there used to be one rule per egress, so a
# zu_body_form() request with its Content-Type overridden was redacted in a
# printout but not on a cassette, and a hook saw every form body in the clear.
is_form_body <- function(req) {
  if (identical(req$body_kind, "form")) {
    return(TRUE)
  }
  h <- req$headers
  ct <- h[tolower(names(h) %||% character()) == "content-type"]
  # As bytes: tolower() raises on a value that is not valid text, and every
  # response redacts its request, so that would fail a request already
  # answered (#359).
  any(grepl(
    "application/x-www-form-urlencoded",
    ct,
    ignore.case = TRUE,
    useBytes = TRUE
  ))
}

# Every field of a request that §42.2 counts as an egress, redacted for
# display. The one request walker: printing, conditions, hooks, cassettes and
# the request a response keeps all go through it, so a field covered for one
# is covered for all.
redact_request_fields <- function(req) {
  if (is.null(req)) {
    return(NULL)
  }
  if (!is.null(req$url)) {
    req$url <- zu_redact_url(req$url)
  }
  req$headers <- zu_redact_headers_for_display(req$headers)
  if (length(req$body) && is_form_body(req)) {
    req$body <- redact_form_bytes(req$body)
  }
  redact_request_proxy(req)
}

# A form body is bytes, and `zu_body_raw()` can give one with a NUL in it
# under a form content type, which `rawToChar()` refuses. This runs inside
# condition construction, so a body it cannot redact becomes the marker
# rather than an error that replaces the condition (review #177). A NUL is
# dropped first: a credential is never a NUL (helper-canary.R does the same).
#
# Every response redacts its request, so a long body is not copied: the C code
# would answer with the marker anyway (ZUH_R_TEXT_MAX), and the copies could
# run out of memory after the server had answered (#382).
redact_form_bytes <- function(body) {
  if (length(body) > 1024^2) {
    return(charToRaw("<redacted>"))
  }
  out <- tryCatch(
    {
      body <- as.raw(body)
      charToRaw(zu_redact_form(rawToChar(body[body != as.raw(0)])))
    },
    error = function(e) NULL
  )
  out %||% charToRaw("<redacted>")
}

# The same for a response, and the request it carries.
redact_response_fields <- function(resp) {
  if (is.null(resp)) {
    return(NULL)
  }
  resp$headers <- zu_redact_headers_for_display(resp$headers)
  if (!is.null(resp$trailers)) {
    resp$trailers <- zu_redact_headers_for_display(resp$trailers)
  }
  if (!is.null(resp$url)) {
    resp$url <- zu_redact_url(resp$url)
  }
  resp$request <- redact_request_fields(resp$request)
  resp
}

#' Redact a form-encoded request body
#'
#' @param body A single `application/x-www-form-urlencoded` string.
#' @return The redacted string.
#' @noRd
zu_redact_form <- function(body) {
  extra <- zu_redact_opt("zuhttp.redact_params")
  vapply(
    as.character(body),
    function(b) {
      .Call(C_zu_redact_form, b, extra)
    },
    character(1),
    USE.NAMES = FALSE
  )
}

#' Header names that carry a secret value
#'
#' @param name A character vector of header names.
#' @return A logical vector.
#' @noRd
zu_is_secret_header <- function(name) {
  .Call(
    C_zu_is_secret_header,
    as.character(name),
    zu_redact_opt("zuhttp.redact_headers")
  )
}

#' Query parameter names that carry a secret value
#'
#' @param name A character vector of parameter names.
#' @return A logical vector.
#' @noRd
zu_is_secret_param <- function(name) {
  .Call(
    C_zu_is_secret_param,
    as.character(name),
    zu_redact_opt("zuhttp.redact_params")
  )
}

#' Redact a set of headers for display
#'
#' Returns the headers with secret values replaced. The originals are
#' untouched: this is for `print()`, traces and conditions (§42.2). The
#' documented asymmetry is that `zu_req_headers()` returns real values,
#' because a user asking for their own header by name is not an accidental
#' disclosure.
#'
#' @param headers A named character vector or list.
#' @return The same shape, with secret values replaced by `<redacted>`.
#' @noRd
zu_redact_headers_for_display <- function(headers) {
  if (length(headers) == 0) {
    return(headers)
  }
  nms <- names(headers)
  if (is.null(nms)) {
    return(headers)
  }
  secret <- zu_is_secret_header(nms)
  secret[is.na(secret)] <- FALSE
  headers[secret] <- "<redacted>"
  # A header that is not secret by name may hold a URL that is (#370):
  # Location, Referer, Link, Azure's x-ms-copy-source. The URL redactor works
  # on text and leaves the rest of a value alone, so every value that could be
  # one goes through it rather than those of a list of names.
  for (i in which(!secret)) {
    if (is.character(headers[[i]])) {
      headers[[i]] <- redact_header_value(headers[[i]])
    }
  }
  headers
}

redact_header_value <- function(v) {
  hit <- which(!is.na(v) & grepl("[?#]|//", v, useBytes = TRUE))
  if (!length(hit)) {
    return(v)
  }
  # Undeclared bytes cannot be translated for the redactor, and an error here
  # would replace the condition being built: hidden whole.
  raw_bytes <- Encoding(v[hit]) == "bytes"
  v[hit[raw_bytes]] <- "<redacted>"
  for (i in hit[!raw_bytes]) {
    v[i] <- redact_urls_in(zu_redact_url(v[i]))
  }
  v
}

# The URL redactor reads one URL, from the start of its text, but Link and
# others hold several (#381). The value was redacted whole first, so that a
# secret that is itself a URL is gone; then each URL in what is left is.
# Cut as bytes, so that the positions do not depend on the locale.
redact_urls_in <- function(x) {
  starts <- gregexpr(
    "(?<=[<,='\"\\s])(?=[A-Za-z][A-Za-z0-9+.-]*://)|(?<=<)(?=//)|(?<=[,\\s])(?=<)",
    x,
    perl = TRUE,
    useBytes = TRUE
  )[[1L]]
  if (starts[1L] == -1L) {
    return(x)
  }
  bytes <- charToRaw(x)
  from <- unique(c(1L, as.integer(starts)))
  to <- c(from[-1L] - 1L, length(bytes))
  pieces <- vapply(
    seq_along(from),
    function(k) {
      piece <- rawToChar(bytes[from[k]:to[k]])
      Encoding(piece) <- Encoding(x)
      zu_redact_url(piece)
    },
    character(1)
  )
  paste(pieces, collapse = "")
}
