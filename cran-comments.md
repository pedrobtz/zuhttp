## Submission

This update fixes the installation failure on CRAN's `r-release-macos-x86_64`,
`r-oldrel-macos-arm64` and `r-oldrel-macos-x86_64` check flavours. Those
builders compile against the macOS 11 SDK, which does not declare the
'Network.framework' HTTP CONNECT functions that 0.1.0 called. The calls are now
compiled only when the SDK declares them; without them, HTTPS through a proxy
is refused with a classed error, as it already was at run time before macOS 14.
The fix was checked by compiling against the macOS 12.1 SDK, which also lacks
those functions.

## R CMD check results

0 errors | 0 warnings | 0 notes

## Test environments

`R CMD check --as-cran` on GitHub Actions, through the reusable workflows in
<https://github.com/pedrobtz/r-actions>:

* macOS (latest), R release — the Network.framework backend, plus a
  build of that backend as a pre-macOS 14 SDK builds it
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
