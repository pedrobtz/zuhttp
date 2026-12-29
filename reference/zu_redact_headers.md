# Additional header names to redact

The defaults are `Authorization`, `Proxy-Authorization`, `Cookie`,
`Set-Cookie`, `X-Api-Key` and `X-Auth-Token`, and the headers that carry
a session token, an encryption key or a copy source's authorization to a
cloud object store (§42.1):

## Usage

``` r
zu_redact_headers(...)
```

## Arguments

- ...:

  Header names, or a single character vector.

## Value

The character vector of extra names now registered, invisibly.

## Details

- AWS: `x-amz-security-token`, `x-amz-s3session-token`,
  `x-amz-server-side-encryption-customer-key` and
  `x-amz-copy-source-server-side-encryption-customer-key`.

- Google Cloud: `x-goog-encryption-key` and
  `x-goog-copy-source-encryption-key`.

- Azure: `x-ms-encryption-key` and `x-ms-copy-source-authorization`.

A redirect to another origin drops these headers too. This adds to the
defaults; it cannot remove one. Each call replaces the names registered
by an earlier call, so pass the whole set at once.

## Examples

``` r
old <- getOption("zuhttp.redact_headers")
zu_redact_headers("X-Session")
# Printed requests, traces, cassettes and conditions now hide it:
req <- zu_request("GET", "https://api.example.com")
zu_headers(req, `X-Session` = "abc123")
#> <zu_request>
#> GET https://api.example.com
#> X-Session: <redacted>
options(zuhttp.redact_headers = old)   # restore
```
