# Perform a request

The boundary between building a request and touching the network (§31.1
principle 2). Client configuration is merged into the request here, by
the rules in
[`zu_client()`](https://pedrobtz.github.io/zuhttp/reference/zu_client.md)
and §31.9.

## Usage

``` r
zu_perform(req, client = zu_default_client(), stream = FALSE)
```

## Arguments

- req:

  A `zu_request` from
  [`zu_request()`](https://pedrobtz.github.io/zuhttp/reference/zu_request.md).

- client:

  A `zu_client`. Always named, never positional (§31.3).

- stream:

  Return as soon as the response headers have arrived, with the body
  unread, and read it with
  [`zu_resp_read()`](https://pedrobtz.github.io/zuhttp/reference/zu_resp_read.md)
  (§65.4). Redirects and retries are complete by then. The connection
  stays with the response until the body is read to its end or
  [`zu_resp_abort()`](https://pedrobtz.github.io/zuhttp/reference/zu_resp_read.md)
  is called; a response dropped half-read is aborted when it is
  garbage-collected. Not with
  [`zu_req_path()`](https://pedrobtz.github.io/zuhttp/reference/zu_req_path.md)
  or
  [`zu_req_callback()`](https://pedrobtz.github.io/zuhttp/reference/zu_req_callback.md):
  a body has one destination. `max_body` still bounds the whole body, so
  a long stream needs it raised (`Inf` for no limit).

## Value

A `zu_response`. By default a 4xx or 5xx status raises a condition
instead; see
[`zu_resp_check()`](https://pedrobtz.github.io/zuhttp/reference/zu_resp_check.md)
and `check = FALSE`. With `stream = TRUE` the body is not read and the
condition is raised after aborting it.

## The request a response keeps

`resp$request` is a redacted copy of the request, so that saving a
response or sending it to a parallel worker does not carry the
credentials that were sent. The headers and URL parameters listed in
[`zu_redact_headers()`](https://pedrobtz.github.io/zuhttp/reference/zu_redact_headers.md)
and
[`zu_redact_params()`](https://pedrobtz.github.io/zuhttp/reference/zu_redact_params.md)
read `<redacted>` there, as do the same parameters in a form body, and a
proxy URL has no user name or password. A form body over 1 MiB is
replaced whole. To send a request again, keep the one you built:
performing `resp$request` would not send the credentials.

Some values are kept as they are: a JSON, raw or file body, a header or
parameter that is not listed, and a function given to
[`zu_req_callback()`](https://pedrobtz.github.io/zuhttp/reference/zu_req_callback.md)
or
[`zu_body_stream()`](https://pedrobtz.github.io/zuhttp/reference/zu_body.md)
together with the variables it can see. The response's own headers and
body are what the server sent, `Set-Cookie` included.

## Examples

``` r
fake <- zu_mock_transport(function(req) zu_response(status = 204L))
zu_perform(zu_request("DELETE", "https://example.com/x"),
           client = zu_client(transport = fake))
#> <zu_response [204 No Content]>
#> DELETE https://example.com/x
#> Body: 0 B in memory
#> Total: 0 ms
```
