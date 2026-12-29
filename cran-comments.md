## Submission

This update fixes security problems in 0.1.1. On a redirect to another host,
0.1.1 passed on headers that hold cloud storage session tokens and encryption
keys. It also showed credentials of presigned URLs in printed output and error
messages, and kept a request's credentials in the response object, so that
saving a response saved them. The issues are public, which is why we would
rather not wait for the usual interval between updates.

It also changes how the macOS build finds the 'Network.framework' HTTP CONNECT
functions, which 0.1.1 compiled out for CRAN's older macOS SDKs: they are now
looked up at run time, so HTTPS through a proxy works in those binaries on
macOS 14 and later.

## R CMD check results

0 errors | 0 warnings | 0 notes

## Test environments

`R CMD check --as-cran` on GitHub Actions, through the reusable workflows in
<https://github.com/pedrobtz/r-actions>:

* macOS (latest), R release — the Network.framework backend, plus an
  install with macOS 11 as the deployment target
* Windows (latest), R release and R-devel — the Schannel backend
* Ubuntu 24.04, R release and oldrel-1 — the OpenSSL backend
* R-hub containers matching CRAN's r-devel Linux flavours: `clang23`
  (`-std=gnu23 -pedantic`), `ubuntu-clang`, `ubuntu-gcc16`
* `nosuggests` (no Suggests installed)
* `nold` (R built `--disable-long-double`)

and, on the compiled code: UBSan (clang and gcc) and ASan (R-hub
`clang-asan`, `gcc-asan`), valgrind with `--leak-check=full`, rchk, LTO,
`gctorture`, GCC `-fanalyzer`, and CRAN's `rcnst`, `rlibro` and `vnu`
checks.

## Reverse dependencies

One CRAN package depends on zuhttp: 'imf.data'. Its 0.3.0 passes
`R CMD check` with this version, with no errors, warnings or notes.

## Notes for the reviewer

* **System requirements.** zuhttp links each platform's own TLS stack and
  trust store rather than bundling one: 'Schannel' on Windows (part of the
  operating system), Apple's 'Network.framework' on macOS (part of the
  operating system), and 'OpenSSL' >= 1.1.1 elsewhere, which `configure`
  locates with `pkg-config` and a compile-and-link fallback, naming the
  package to install when it is missing. zlib is linked on every platform.
  No certificate bundle is shipped.

* **Bundled code.** Three libraries are compiled in: 'picohttpparser'
  (MIT), a subset of 'uriparser' (BSD-3-Clause), and the `lib/` directory of
  'nghttp2' (MIT), which includes 'sfparse'. Their copyright holders are in
  `Authors@R` with role `cph`, their details in `inst/COPYRIGHTS`, and their
  full licence texts are installed under `licenses/`.

* **No network access during checks.** Examples use a mock transport and run
  offline; the few that make a real request are guarded by `interactive()`.
  Tests that need the network run only when `ZU_TEST_NETWORK=1` is set, which
  CRAN does not set; the certificate tests use committed test certificates and
  a loopback server, and skip on CRAN.

* **Method references.** There is no publication describing the package's
  methods. It implements HTTP/1.1 as specified in RFC 9110
  (<doi:10.17487/RFC9110>) and RFC 9112 (<doi:10.17487/RFC9112>), and HTTP/2
  as specified in RFC 9113 (<doi:10.17487/RFC9113>).
