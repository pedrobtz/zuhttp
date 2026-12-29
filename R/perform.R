# §31.12 — the transport is an explicit client dependency, not a hidden global.
#
# zu_perform() does the merging (§31.9) and then hands a fully resolved request
# to a transport. Substituting the transport is therefore how you test package
# code that makes HTTP calls, rather than mocking .Call or shimming the
# network, and it is the seam record/replay (§37) is built on.

#' Transports
#'
#' A transport is the object that actually performs a request.
#' The default is the network. `zu_mock_transport()` takes a
#' function of one argument — the resolved request — and returns whatever that
#' function returns, so package tests can exercise their own code without a
#' network, a server, or an internet-dependent CRAN check.
#'
#' @section Lifecycle:
#' Experimental (D-65). The testing tools are exported so that package tests can
#' run without a network, and may still change before 1.0; the request
#' functions, response accessors and conditions are the stable API.
#'
#' @param handler A function of one argument (a `zu_request` with client
#'   configuration already merged in) returning a [zu_response()]; or one or
#'   more [zu_stub()]s, which match on method, URL, headers and body (§37).
#' @param ... Further [zu_stub()]s.
#' @return A transport object, for `zu_client(transport = )`.
#' @name zu_transport
#' @examples
#' fake <- zu_mock_transport(function(req) {
#'   zu_response(
#'     status = 200L,
#'     body = charToRaw('{"ok":true}'),
#'     headers = c("Content-Type" = "application/json")
#'   )
#' })
#' r <- zu_get("https://example.com", client = zu_client(transport = fake))
#' zu_resp_status(r)
#' zu_resp_json(r)
NULL

# The default transport: the network, through C_zu_perform.
zu_native_transport <- function() {
  structure(list(), class = c("zu_native_transport", "zu_transport"))
}

#' @rdname zu_transport
#' @export
zu_mock_transport <- function(handler = NULL, ...) {
  stubs <- c(
    if (inherits(handler, "zu_stub")) {
      list(handler)
    } else if (is.list(handler) && !is.function(handler)) {
      handler
    },
    list(...)
  )
  if (length(stubs)) {
    if (!all(vapply(stubs, inherits, logical(1), "zu_stub"))) {
      stop("every stub must come from zu_stub()", call. = FALSE)
    }
    # An environment, not a list: `times` has to count across calls, and a
    # transport is copied by value into every request that uses it.
    state <- new.env(parent = emptyenv())
    state$stubs <- stubs
    return(structure(
      list(state = state),
      class = c("zu_mock_transport", "zu_transport")
    ))
  }
  if (!is.function(handler)) {
    stop(
      "zu_mock_transport() needs a handler function or one or more zu_stub()s",
      call. = FALSE
    )
  }
  structure(
    list(handler = handler),
    class = c("zu_mock_transport", "zu_transport")
  )
}

#' Perform a request through a transport
#'
#' Internal dispatch over the native, mock and cassette transports. The
#' generic is not exported: §31.12 keeps the transport contract internal until
#' a second implementation outside this package needs it. Methods receive a
#' resolved request and return a [zu_response()].
#'
#' @param transport A transport object.
#' @param req A resolved `zu_request`.
#' @return A `zu_response`.
#' @noRd
zu_transport_perform <- function(transport, req) {
  UseMethod("zu_transport_perform")
}

#' @export
zu_transport_perform.zu_native_transport <- function(transport, req) {
  p <- req$resolved
  h <- req$headers
  raw <- .Call(
    C_zu_perform,
    req$method,
    req$url,
    if (length(h)) names(h) else NULL,
    if (length(h)) unname(h) else NULL,
    req$body,
    # §24.3: this attempt's share of the budget when the retry
    # loop set one; the whole merged `timeout` when the transport
    # is called outside the retry loop.
    timeout_ms(req$attempt_budget %||% p$timeout),
    as.integer(p$redirects),
    isTRUE(p$verify),
    as.numeric(p$max_body),
    p$user_agent %||% default_user_agent(),
    isTRUE(p$decode),
    req$pool,
    req$path,
    req$callback,
    p$proxy,
    check_tls(p$tls, p$verify),
    isTRUE(req$trace),
    # §42.1's configurable names. Parameters for the URLs the engine
    # traces and puts in messages, which it redacts itself (§42.2)
    # rather than handing R something to remember to clean; headers
    # for what a cross-origin redirect must not carry on (§19.2).
    list(
      zu_redact_opt("zuhttp.redact_params"),
      zu_redact_opt("zuhttp.redact_headers")
    ),
    p$http2 %||% "auto",
    isTRUE(req$stream),
    req$body_stream,
    # §65.4: each zu_resp_read() wait is bounded by the request's `timeout`
    # afresh, not by this attempt's share of the total budget above.
    timeout_ms(p$timeout)
  )
  # §27.1: by here the sink has been committed, so the destination is a fact
  # about this response rather than something that was merely asked for. Set
  # in the transport and not in zu_perform() because only a transport that
  # actually wrote the file can honestly claim one — a mock or a cassette
  # replay did not, and must keep reporting NULL.
  if (!is.null(req$path)) {
    raw$path <- req$path
  }
  structure(raw, class = "zu_response")
}

# §27 for a body a mock or a cassette holds whole: the native transport
# hands the body to `callback` and leaves the response body empty, and a mock
# never called it, so a test of a callback against a mock exercised nothing
# (the bug hunt's R-layer slice). One chunk, then the same empty body. A
# `path` is not written: a mock reports no path, by design (test-download.R).
deliver_held_body <- function(resp, r) {
  b <- resp$body %||% raw()
  if (length(b)) {
    r$callback(b)
  }
  resp$body <- raw()
  resp
}

# §17.2 `zuhttp/<version>`, from DESCRIPTION, so the version on the wire has
# one definition. Resolved here, in the transport that sends it, so a request
# and its response still record `user_agent = NULL` for "the default".
default_user_agent <- function() {
  paste0("zuhttp/", getNamespaceVersion("zuhttp"))
}

# The deadline crosses into C as an int of milliseconds, so timeout = Inf --
# a reasonable way to write "no timeout" — must land on the largest value
# that survives the conversion rather than on NA, which C would read as
# INT_MIN and silently replace with the 30-second default.
timeout_ms <- function(seconds) {
  ms <- seconds * 1000
  if (!is.finite(ms) || ms > .Machine$integer.max) {
    .Machine$integer.max
  } else {
    # Up, never down: as.integer() truncated 1.001 s to 1000 ms and a
    # positive 0.0005 s to 0, which timed out at once (and 0 is not a
    # budget). A positive timeout is at least 1 ms.
    max(1L, as.integer(ceiling(round(ms, 6))))
  }
}

#' @export
zu_transport_perform.zu_mock_transport <- function(transport, req) {
  req <- collect_body_stream(req)
  if (!is.null(transport$state)) {
    stubs <- transport$state$stubs
    for (i in seq_along(stubs)) {
      if (!stub_matches(stubs[[i]], req)) {
        next
      }
      # Count the match before running the response, so a handler that itself
      # performs a request cannot re-enter this stub past its `times`.
      stubs[[i]]$matched <- stubs[[i]]$matched + 1L
      transport$state$stubs <- stubs
      r <- stubs[[i]]$response
      resp <- if (is.function(r)) r(req) else r
      return(check_mock_response(resp))
    }
    # Naming the request is the whole value of this error: an unmatched mock
    # otherwise surfaces as a confusing NULL several frames later.
    stop(
      "no zu_stub() matched ",
      req$method,
      " ",
      zu_redact_url(req$url),
      "\n  ",
      length(stubs),
      " stub(s) were tried",
      call. = FALSE
    )
  }
  check_mock_response(transport$handler(req))
}

# §65.7: a mock has no wire, so a streamed body is collected into an ordinary
# one before the handler or a stub sees it; the handler sees what was sent.
collect_body_stream <- function(req) {
  f <- req$body_stream
  if (is.null(f)) {
    return(req)
  }
  pieces <- list()
  repeat {
    p <- f()
    if (is.null(p)) {
      break
    }
    if (!is.raw(p)) {
      stop(
        "the request body function must return a raw vector, or NULL at the end",
        call. = FALSE
      )
    }
    pieces[[length(pieces) + 1L]] <- p
  }
  req$body <- if (length(pieces)) do.call(c, pieces) else raw()
  req$body_stream <- NULL
  req
}

check_mock_response <- function(resp) {
  if (!inherits(resp, "zu_response")) {
    stop(
      "a mock transport must return a zu_response(); got ",
      class(resp)[[1]],
      call. = FALSE
    )
  }
  resp
}

#' @export
zu_transport_perform.default <- function(transport, req) {
  stop(
    "`transport` must be a transport object, e.g. zu_mock_transport(); got ",
    class(transport)[[1]],
    call. = FALSE
  )
}

# Apply §31.9 to produce a request that needs no further context: absolute URL
# with the query attached, every header merged, every policy decided.
resolve_request <- function(req, client) {
  url <- req$url
  if (!is_absolute_url(url)) {
    url <- join_url(client$base_url, url)
  }
  # #331, D-110: refused here as well as in the engine, so a mock or a
  # cassette refuses what the network would; the engine's check also holds
  # a redirect's Location to it. The credentials are never repeated.
  if (grepl("^[A-Za-z][A-Za-z0-9+.-]*://[^/?#]*@", url)) {
    zu_stop(
      "zu_url_error",
      paste0(
        "the URL carries credentials (user:password@), which are never ",
        "sent; give them as a header instead, e.g. ",
        "headers = c(Authorization = ...)"
      ),
      url = zu_redact_url(url)
    )
  }

  # An explicit NA Content-Type is checked before the merge drops it: it
  # means "send none", and the body's implied type was added regardless.
  ct_erased <- any(
    tolower(names(req$headers)) == "content-type" & is.na(req$headers)
  )
  headers <- merge_headers(client$headers, req$headers)
  # The content type implied by the body is a default, so it loses to any
  # header that survived the merge (§31.6: a semantic body sets its content
  # type unless one is set; §28.3).
  if (
    !is.null(req$content_type) &&
      !ct_erased &&
      !any(tolower(names(headers)) == "content-type")
  ) {
    headers <- c(headers, structure(req$content_type, names = "Content-Type"))
  }

  policy <- lapply(
    policy_fields(),
    merge_policy,
    client = client,
    req_policy = req$policy
  )
  names(policy) <- policy_fields()

  # Before the warning below: `verify = NA` or `"yes"` would otherwise turn
  # verification off with only a warning, and `check`/`decode` silently, since
  # everything downstream reads them with isTRUE() (§14.1; D-56 in spirit — an
  # unreadable setting is refused, never read as the weaker one).
  for (f in c("verify", "check", "decode")) {
    v <- policy[[f]]
    if (!is.logical(v) || length(v) != 1L || is.na(v)) {
      stop("`", f, "` must be TRUE or FALSE", call. = FALSE)
    }
  }
  # §65.1: one of three words, refused otherwise rather than read as one.
  if (
    !is.character(policy$http2) ||
      length(policy$http2) != 1L ||
      !policy$http2 %in% c("auto", "required", "off")
  ) {
    stop('`http2` must be "auto", "required" or "off"', call. = FALSE)
  }
  # Named, as every other policy field is: retry = 3 or TRUE failed later
  # with "$ operator is invalid for atomic vectors".
  if (!is.null(policy$retry) && !inherits(policy$retry, "zu_retry_policy")) {
    stop(
      "`retry` must come from zu_retry(), e.g. zu_retry(attempts = 3)",
      call. = FALSE
    )
  }
  # NA sent "User-Agent: NA"; c("a", "b") or 5 sent the default instead.
  ua <- policy$user_agent
  if (!is.null(ua) && (!is.character(ua) || length(ua) != 1L || is.na(ua))) {
    stop("`user_agent` must be a single string, or NULL", call. = FALSE)
  }
  if (!isTRUE(policy$verify)) {
    # Not a message that can be switched off: turning verification off is the
    # most consequential thing a caller can do here (§14.1).
    warning(
      "verify = FALSE disables certificate AND hostname checking; ",
      "anyone on the network path can read and alter this request.",
      call. = FALSE
    )
  }
  if (
    !is.numeric(policy$timeout) ||
      length(policy$timeout) != 1L ||
      is.na(policy$timeout) ||
      policy$timeout <= 0
  ) {
    stop("`timeout` must be a positive number of seconds", call. = FALSE)
  }
  # The transport sends it to C as an integer; NA read as INT_MIN, and so
  # as "follow none" (#221).
  check_whole(policy$redirects, "redirects", min = 0)
  # Not merely a range check: the C side reads max_body == 0 as "use the
  # default", so a caller writing max_body = 0 to mean "refuse any body"
  # would silently get 16 MB. Refuse the value rather than honour the
  # opposite of what it says.
  if (
    !is.numeric(policy$max_body) ||
      length(policy$max_body) != 1L ||
      is.na(policy$max_body) ||
      policy$max_body < 1
  ) {
    stop("`max_body` must be at least 1 byte", call. = FALSE)
  }

  # §27: a response body has one destination. init.c picks the callback when
  # both are set, so a caller who passed both got no file and no warning — the
  # download simply did not happen. Refused here rather than in zu_req_path()
  # and zu_req_callback(), so the pipeline and the one-shot form give the same
  # answer, and so the order the two were set in cannot change it.
  if (!is.null(req$path) && !is.null(req$callback)) {
    stop(
      "`path` and `callback` are mutually exclusive: a response body has ",
      "one destination. Write to the file and read it back, or take the ",
      "chunks and write them yourself.",
      call. = FALSE
    )
  }

  req$url <- url_with_query(url, merge_query(client$query, req$query))
  req$query <- NULL # folded into the URL; one representation
  req$headers <- headers
  req$resolved <- policy
  # §26.5: resolved here, not in the transport, because this is the last point
  # that can see the client. A transport receives a request that needs no
  # further context — that is the whole contract (§31.12) — so the pool has to
  # travel with it rather than be looked up later.
  req$pool <- client_pool(client)
  req
}

#' Perform a request
#'
#' The boundary between building a request and touching the network
#' (§31.1 principle 2). Client configuration is merged into the request here,
#' by the rules in [zu_client()] and §31.9.
#'
#' @param req A `zu_request` from [zu_request()].
#' @param client A `zu_client`. Always named, never positional (§31.3).
#' @param stream Return as soon as the response headers have arrived, with
#'   the body unread, and read it with [zu_resp_read()] (§65.4). Redirects and
#'   retries are complete by then. The connection stays with the response
#'   until the body is read to its end or [zu_resp_abort()] is called; a
#'   response dropped half-read is aborted when it is garbage-collected. Not
#'   with [zu_req_path()] or [zu_req_callback()]: a body has one destination.
#'   `max_body` still bounds the whole body, so a long stream needs it raised
#'   (`Inf` for no limit).
#' @return A `zu_response`. By default a 4xx or 5xx status raises a condition
#'   instead; see [zu_resp_check()] and `check = FALSE`. With `stream = TRUE`
#'   the body is not read and the condition is raised after aborting it.
#'
#' @section The request a response keeps:
#' `resp$request` is a redacted copy of the request, so that saving a response
#' or sending it to a parallel worker does not carry the credentials that were
#' sent. The headers and URL parameters listed in [zu_redact_headers()] and
#' [zu_redact_params()] read `<redacted>` there, as do the same parameters in
#' a form body, and a proxy URL has no user name or password. A form body over
#' 1 MiB is replaced whole. To send a
#' request again, keep the one you built: performing `resp$request` would not
#' send the credentials.
#'
#' Some values are kept as they are: a JSON, raw or file body, a header or
#' parameter that is not listed, and a function given to [zu_req_callback()]
#' or [zu_body_stream()] together with the variables it can see. The
#' response's own headers and body are what the server sent, `Set-Cookie`
#' included.
#' @export
#' @examples
#' fake <- zu_mock_transport(function(req) zu_response(status = 204L))
#' zu_perform(zu_request("DELETE", "https://example.com/x"),
#'            client = zu_client(transport = fake))
zu_perform <- function(req, client = zu_default_client(), stream = FALSE) {
  req <- check_req(req)
  check_client(client)
  if (!isTRUE(stream) && !isFALSE(stream)) {
    stop("`stream` must be TRUE or FALSE", call. = FALSE)
  }
  # D-53, §65.4: one destination per body.
  if (stream && (!is.null(req$path) || !is.null(req$callback))) {
    stop(
      "`stream = TRUE` cannot be combined with `path` or `callback`: ",
      "a response body has one destination",
      call. = FALSE
    )
  }
  req$stream <- stream
  # §27.4. A streaming callback runs arbitrary R code, which may call zu_get()
  # again. Re-entrancy is permitted — but not on the client whose connection
  # is currently being read, which would deadlock on a pool slot or interleave
  # writes onto a live connection. The flag lives in the client's pool_state
  # environment because that is already the one reference cell a client
  # carries, and it is set only while the user's callback is on the stack, so
  # ordinary nesting through middleware is unaffected.
  st <- attr(client, "pool_state")
  if (is.environment(st) && isTRUE(st$in_callback)) {
    stop(
      "a streaming callback cannot make a request on the same client\n",
      "  it would reuse the connection it is currently reading from\n",
      "  use a different client, or collect the data and request afterwards",
      call. = FALSE
    )
  }

  r <- resolve_request(req, client)
  if (is.function(r$callback)) {
    r$callback <- guard_callback(r$callback, st)
  }
  # §27.4, §65.7: a request body function is a callback too, run while its
  # connection is live; the same rule holds for it (review #155).
  if (is.function(r$body_stream)) {
    r$body_stream <- guard_body_stream(r$body_stream, st)
  }
  hooks <- client$hooks %||% list()

  t0 <- proc.time()[["elapsed"]]
  # §24.3: `total` is a wall-clock budget for the WHOLE call — every redirect
  # hop and every retry attempt, never reset between them. It is the only
  # reading under which zu_get(url, timeout = 30) actually returns in 30s.
  deadline_at <- t0 + r$resolved$timeout

  # §31.13: middleware wraps request execution; the retry loop is inside it,
  # so a user's middleware sees one logical request and not each attempt.
  terminal <- function(rq) attempt_with_retries(rq, client, hooks, deadline_at)
  resp <- compose_middleware(check_middleware(client$middleware), terminal)(r)
  elapsed <- proc.time()[["elapsed"]] - t0

  if (!inherits(resp, "zu_response")) {
    stop(
      "middleware must return a zu_response(); got ",
      class(resp)[[1]],
      call. = FALSE
    )
  }

  # Fields the transport should not have to fill in, and that a mock would
  # otherwise have to fake to keep the accessors honest. The native
  # transport reports the method it sent, which a 303 rewrites (#220).
  resp$method <- resp$method %||% r$method
  # §65.4: a transport that did not stream (a mock, a cassette) holds the
  # whole body; zu_resp_read() serves it in pieces from this cursor.
  if (
    !inherits(client$transport, "zu_native_transport") &&
      is.null(resp$stream) &&
      !isTRUE(r$stream) &&
      !is.null(r$callback)
  ) {
    resp <- deliver_held_body(resp, r)
  }
  if (isTRUE(r$stream) && is.null(resp$stream)) {
    resp$read_state <- new.env(parent = emptyenv())
    resp$read_state$pos <- 0
    resp$read_state$max_body <- r$resolved$max_body
  } else if (
    is.null(resp$stream) &&
      length(resp$body) > (r$resolved$max_body %||% Inf)
  ) {
    # A mock or cassette body is held whole, so §40's cap is checked here;
    # it was ignored, and a test of a caller's max_body passed against a
    # mock that the network would have refused.
    zu_stop(
      "zu_body_limit_error",
      sprintf(
        "the response body exceeds max_body (%s bytes)",
        format(r$resolved$max_body)
      ),
      url = zu_redact_url(r$url)
    )
  }
  if (is.null(resp$url)) {
    resp$url <- zu_redact_url(r$url)
  }
  resp$timings <- c(total = elapsed)
  # Without the pool: a response is a value, and holding the live pool's
  # external pointer kept every idle connection reachable for as long as any
  # response was, and made identical() on two responses compare pointers.
  # Redacted, because a response is saved and sent to parallel workers, and
  # serialize() writes what print() hides (#359, D-114). Nothing below or in
  # the accessors needs the real values; `r` still has them.
  resp$request <- redact_request_fields(r)
  resp$request$pool <- NULL
  if (is.null(resp$redirects)) {
    resp$redirects <- 0L
  }

  fire_hook(
    hooks,
    "after_response",
    list(request = r, response = resp, attempt = resp$attempts %||% 1L)
  )
  if (isTRUE(r$resolved$check)) {
    # A streamed body nobody will read once the condition is raised: give
    # the connection back now rather than at the next garbage collection.
    if (!is.null(resp$stream) && resp$status >= 400L) {
      zu_resp_abort(resp)
    }
    zu_resp_check(resp)
  }
  resp
}

# §33.1. All three preconditions must hold, and each defaults to "no".
#
# Admissibility is decided ONCE, before the first attempt, and not re-derived
# per failure: whether a request may be replayed is a property of the request,
# and re-asking it inside the loop invites a code path where it answers
# differently on attempt three than on attempt one.
attempt_with_retries <- function(r, client, hooks, deadline_at) {
  policy <- r$resolved$retry %||% zu_retry(attempts = 1L)
  may_replay <- policy$attempts > 1L && zu_req_replay_safe(r)

  # §33.1's third condition, and §28.2's promise to refuse rather than
  # truncate. Raised eagerly: a caller who asked for retries on a body that
  # cannot be replayed has a bug, and discovering it only on the first
  # failure makes it intermittent.
  if (may_replay && !zu_body_rewindable(r)) {
    zu_stop(
      "zu_body_not_replayable",
      "this request's body cannot be replayed, so it cannot be retried",
      url = r$url
    )
  }

  attempt <- 1L
  repeat {
    fire_hook(hooks, "before_request", list(request = r, attempt = attempt))
    cnd <- NULL
    ar <- attempt_request(r, policy, deadline_at)
    delivered <- watch_delivery(ar)
    # The attempt travels with the request: a cassette in auto mode must
    # record a retry rather than replay the attempt it is retrying.
    delivered$request$attempt <- attempt
    resp <- tryCatch(
      zu_transport_perform(client$transport, delivered$request),
      zu_error = function(e) {
        cnd <<- e
        NULL
      }
    )

    if (!may_replay || attempt >= policy$attempts) {
      break
    }
    # D-81: bytes a callback has received, and whatever it did with them,
    # cannot be taken back. A retry after that handed it a second body
    # behind the first — a 503's "ERROR" then a 200's "OK", as "ERROROK",
    # reported as one clean 200. Replay safety is a property of the request;
    # this is a property of what already happened to the response.
    if (delivered$any()) {
      break
    }
    v <- retry_verdict(resp, cnd, policy)
    if (!isTRUE(v$retry)) {
      break
    }
    delay <- backoff_delay(policy, attempt, v$after)
    # §33.3: check the budget BEFORE sleeping and fail now rather than sleep
    # past the deadline. Without this, `timeout = 30` with three retries is a
    # promise the client cannot keep.
    left <- deadline_at - proc.time()[["elapsed"]]
    if (left <= 0 || delay >= left) {
      break
    }
    # §65.4: a streamed response that is about to be retried is never read.
    # Only now is it certain to be: aborted before the budget check, the
    # response the loop then returned had lost its body (#218).
    if (!is.null(resp$stream)) {
      zu_resp_abort(resp)
    }

    fire_hook(
      hooks,
      "before_retry",
      list(request = r, attempt = attempt, delay = delay, why = v$why)
    )
    retry_sleep(delay, deadline_at)
    attempt <- attempt + 1L
    fire_hook(hooks, "after_retry", list(request = r, attempt = attempt))
  }

  # A condition that survived the loop is the caller's to see, unchanged.
  if (is.null(resp)) {
    stop(cnd)
  }
  resp$attempts <- attempt
  resp
}

# §24.3: an attempt is given what is left of `total`, and no more than
# `attempt_timeout`. Handing every attempt the whole `total` bounded only the
# sleeps between attempts, so three slow attempts could run for three times
# what the caller asked.
#
# The share travels as its own field, `attempt_budget`, and NOT by rewriting
# `resolved$timeout`: the resolved policy is the outcome of the §31.9 merge and
# nothing else, so two spellings of the same request resolve identically and a
# test can say so with identical(). A clock reading folded into it made that
# comparison flicker by a millisecond, or by a floating-point epsilon, from
# one CI leg to the next. The field is the transport's alone: hooks,
# conditions and the returned response carry the request as the caller
# resolved it, and a transport called outside this loop finds no budget and
# falls back to `resolved$timeout`.
#
# The floor matters, because the engine reads a timeout of 0 as "use the
# default" (30 s), which is the opposite of an exhausted budget. `timeout`
# itself is in the min() because `left` can come out a rounding error above
# it when no time has passed, and an attempt must never be given more than
# was asked.
attempt_request <- function(r, policy, deadline_at) {
  left <- deadline_at - proc.time()[["elapsed"]]
  r$attempt_budget <- max(
    0.001,
    min(r$resolved$timeout, left, policy$attempt_timeout %||% Inf)
  )
  r
}

# D-81: whether this attempt's callback was handed any bytes. Wraps the
# callback of the attempt's copy only, so the request that hooks and
# conditions see is the caller's.
watch_delivery <- function(req) {
  seen <- FALSE
  f <- req$callback
  if (is.function(f)) {
    req$callback <- function(chunk) {
      if (length(chunk)) {
        seen <<- TRUE
      }
      f(chunk)
    }
  }
  list(request = req, any = function() seen)
}

# §27.4: mark the client as "inside a callback" for exactly as long as the
# user's function is on the stack, and no longer. on.exit() rather than a
# plain assignment after the call, so an error thrown by the callback — which
# §27.3 re-signals — still clears the flag and does not leave the client
# permanently unusable.
guard_body_stream <- function(f, state) {
  force(f) # as in guard_callback(): the caller rebinds the name to this
  if (!is.environment(state)) {
    return(f)
  }
  function() {
    state$in_callback <- TRUE
    on.exit(state$in_callback <- FALSE, add = TRUE)
    f()
  }
}

guard_callback <- function(f, state) {
  # force() is load-bearing, not defensive. The caller writes
  #   r$callback <- guard_callback(r$callback, st)
  # so `f` is a promise for `r$callback` in the caller's frame — and that
  # binding is replaced by THIS wrapper before the promise is ever forced.
  # Without force(), calling f(chunk) evaluates the promise, gets the wrapper
  # back, and recurses until R's expression depth runs out. The symptom is an
  # "evaluation nested too deeply" from inside a C callback, which points
  # nowhere near the actual cause.
  force(f)
  if (!is.environment(state)) {
    return(f)
  }
  function(chunk) {
    state$in_callback <- TRUE
    on.exit(state$in_callback <- FALSE, add = TRUE)
    f(chunk)
  }
}
