#!/bin/sh
# zuhttp's per-OS checks, one job per OS: run by r-actions' platforms.yml as
#
#   bash tools/ci/platform.sh macos|windows
#
# with R_ACTIONS_PROFILE quick or full (.claude/shared/ci.md, "A package's own
# workflows"). These were eight macOS jobs and four Windows jobs across
# c-core, network and fuzz.yaml; a pull request now waits for one runner of
# each. Every check is a command that `set -e` stops at, preceded by a
# `::group::` line, so the log still names the check that failed. Linux keeps
# its own jobs in those workflows.
set -eu
os=$1
full=false; [ "${R_ACTIONS_PROFILE:-full}" = full ] && full=true
step() { echo "::endgroup::"; echo "::group::$*"; }
trap 'echo "::endgroup::"' EXIT
echo "::group::start ($os, profile ${R_ACTIONS_PROFILE:-full})"

macos() {
  brew list openssl@3 >/dev/null 2>&1 || brew install openssl@3
  openssl_bin="$(brew --prefix openssl@3)/bin/openssl"
  export PKG_CONFIG_PATH="/opt/homebrew/opt/openssl@3/lib/pkgconfig:/usr/local/opt/openssl@3/lib/pkgconfig"

  step "C core: warnings as errors (c-core)"
  ZU_TEST_TRACE=1 make -C ctest strict
  # The C core under ASan and the OpenSSL engine tests run on Linux on every
  # pull request (c-core.yaml, network.yaml); OpenSSL is not the macOS
  # backend. Here they are the second-OS repeat, which ci.md puts in the full
  # profile, so a quick pull request's macOS job stays under ten minutes.
  if $full; then
    step "C core: ASan + UBSan (c-core; full profile)"
    ZU_TEST_TRACE=1 make -C ctest asan
    step "C core with the DNS assertions (network: net-online; full profile)"
    ZU_TEST_DNS=1 make -C ctest run

    step "TLS engine tests on OpenSSL (network: S7; full profile)"
    make -C ctest tls
    make -C ctest tls-asan
    step "63.2 slice in C on OpenSSL, and under ASan + UBSan (#231; full profile)"
    make -C ctest engine
    make -C ctest engine-asan
    step "OpenSSL end of stream, pool liveness, renegotiation (D-86, #215; full profile)"
    OPENSSL="$openssl_bin" make -C ctest tls-eof
    OPENSSL="$openssl_bin" make -C ctest tls-eof-asan
  fi
  step "Network.framework fork drop (#249)"
  OPENSSL="$openssl_bin" make -C ctest tls-fork-nw
  OPENSSL="$openssl_bin" make -C ctest tls-fork-nw-asan
  step "Network.framework receive backpressure (#311)"
  make -C ctest tls-rx-nw

  step "S9 slice on Network.framework + SecTrust, and under ASan + UBSan"
  make -C ctest engine-nw
  make -C ctest engine-nw-asan
  step "S9 slice as macOS < 14 sees it (proxied HTTPS refused)"
  rm -f ctest/zuh_engtest_nw
  make -C ctest engine-nw NW_FLAGS=-DZUH_NW_ASSUME_NO_PROXY_API=1
  rm -f ctest/zuh_engtest_nw
  step "Proxied HTTPS with each HTTP CONNECT function missing (D-115)"
  make -C ctest tls-proxy-nw
  step "No function newer than macOS 11, and none of clang's (#356, #364)"
  # CRAN's Intel and oldrel macOS builders compile against the macOS 11 SDK,
  # which declares nothing newer, and no runner has an SDK that old. Built for
  # macOS 11 instead, a call to a newer function is an error here, unless
  # __builtin_available guards it, and that is a call to the clang runtime
  # function whose absence broke Posit Package Manager's binary.
  nw_obj="$RUNNER_TEMP/zuh_tls_nw_macos11.o"
  cc -c -mmacosx-version-min=11.0 -Werror=unguarded-availability \
    -Werror=unguarded-availability-new -DNDEBUG -DNGHTTP2_STATICLIB \
    -Isrc -Isrc/vendor/picohttpparser \
    -Isrc/vendor/uriparser -Isrc/vendor/nghttp2 \
    -o "$nw_obj" src/zuh_tls_nw.c
  nm -u "$nw_obj" > "$nw_obj.txt"
  grep -q '_nw_connection_create' "$nw_obj.txt"   # nm listed something
  if grep -E 'VersionAtLeast|_nw_proxy_config_|_nw_privacy_context_add_proxy' "$nw_obj.txt"; then
    echo "zuh_tls_nw.c must look these up at run time (D-115)" >&2
    exit 1
  fi
  step "Installs and loads when linked without clang's runtime (#364)"
  # As Posit Package Manager's build behaved: R links with -undefined
  # dynamic_lookup, so a missing function shows only when the package loads,
  # which is R CMD INSTALL's last step. Built from a copy, so that no object
  # for macOS 11 is left for the install below.
  mkdir -p "$RUNNER_TEMP/macos11/lib"
  git archive --prefix=zuhttp/ HEAD | tar -x -C "$RUNNER_TEMP/macos11"
  echo 'SHLIB_LIBADD = -nodefaultlibs -lSystem' > "$RUNNER_TEMP/macos11/Makevars"
  MACOSX_DEPLOYMENT_TARGET=11.0 R_MAKEVARS_USER="$RUNNER_TEMP/macos11/Makevars" \
    R CMD INSTALL --library="$RUNNER_TEMP/macos11/lib" "$RUNNER_TEMP/macos11/zuhttp"
  nm -u "$RUNNER_TEMP/macos11/lib/zuhttp/libs/zuhttp.so" > "$RUNNER_TEMP/macos11/nm.txt"
  grep -q '_nw_connection_create' "$RUNNER_TEMP/macos11/nm.txt"
  if grep 'VersionAtLeast' "$RUNNER_TEMP/macos11/nm.txt"; then exit 1; fi

  step "Install the package"
  R CMD INSTALL .
  step "Fork guard (R-12)"
  NOT_CRAN=true ZU_TEST_NETWORK=1 Rscript tools/ci-fork-guard.R
  step "h11, for the HTTP/1.1 parser comparison"
  python3 -m venv "$RUNNER_TEMP/h11venv"
  "$RUNNER_TEMP/h11venv/bin/pip" install --quiet h11==0.16.0
  step "63.2 slice from R, with the network suite"
  PATH="$RUNNER_TEMP/h11venv/bin:$PATH" ZU_TEST_NETWORK=1 NOT_CRAN=true \
    Rscript tools/ci-run-tests.R

  if $full; then
    step "Fuzz corpus replay, and under ASan + UBSan (full profile)"
    make -C fuzz replay-run
    make -C fuzz replay-asan
  fi
}

windows() {
  cc=$(R CMD config CC)
  step "C core: warnings as errors, with R's toolchain (c-core)"
  echo "using the R toolchain: $cc"; $cc --version | head -2
  ZU_TEST_TRACE=1 make -C ctest strict CC="$cc"

  step "S1: Rtools' Schannel headers"
  # Toolchain identity
  (cd spike/windows-schannel && {
    echo "R CC     : $(R CMD config CC)"
    echo "R CFLAGS : $(R CMD config CFLAGS)"
    $(R CMD config CC) --version | head -2
  })
  # Probe A — macro-level report (always compiles)
  (cd spike/windows-schannel && {
    CC=$(R CMD config CC)
    $CC -O1 -o probe.exe probe.c -lsecur32 -lcrypt32 -lws2_32
    ./probe.exe
  })
  # Probe B — does SCH_CREDENTIALS exist at the default target?
  (cd spike/windows-schannel && {
    CC=$(R CMD config CC)
    if $CC -fsyntax-only probe_struct.c 2> struct_err.txt; then
      echo "SCH_CREDENTIALS: PRESENT at the toolchain's default _WIN32_WINNT."
    else
      echo "SCH_CREDENTIALS: MISSING at the toolchain's default _WIN32_WINNT."
      echo "--- compiler output (first 5 lines) ---"
      head -5 struct_err.txt
    fi
  })
  # Probe C — retry with _WIN32_WINNT=0x0A00  (gate for R-3)
  (cd spike/windows-schannel && {
    CC=$(R CMD config CC)
    echo "Retrying with -D_WIN32_WINNT=0x0A00 -DNTDDI_VERSION=0x0A000000"
    if $CC -fsyntax-only -D_WIN32_WINNT=0x0A00 -DNTDDI_VERSION=0x0A000000 \
           probe_struct.c 2> struct_err_win10.txt; then
      echo
      echo "SCH_CREDENTIALS: PRESENT once the target is raised to Windows 10."
      echo "::notice::S1 verdict: Rtools DOES ship the TLS 1.3 Schannel declarations; they are gated behind _WIN32_WINNT>=0x0A00. Fix is a compile flag, not local struct declarations. R-3 downgraded."
      $CC -O1 -D_WIN32_WINNT=0x0A00 -DNTDDI_VERSION=0x0A000000 \
          -o probe_win10.exe probe.c -lsecur32 -lcrypt32 -lws2_32
      echo
      echo "--- full report at _WIN32_WINNT=0x0A00 ---"
      ./probe_win10.exe
    else
      echo
      echo "SCH_CREDENTIALS: STILL MISSING even at _WIN32_WINNT=0x0A00."
      echo "--- compiler output ---"
      cat struct_err_win10.txt
      echo "::warning::S1 verdict: Rtools genuinely lacks SCH_CREDENTIALS. zuhttp must declare it locally (design 47.4) or ship Windows TLS 1.2-only. R-3 confirmed."
    fi
  })

  step "S8: the Schannel backend compiled on its own"
  $cc -std=c99 -Wall -Wextra -c -Isrc -Isrc/vendor/picohttpparser \
      -o /tmp/sch.o src/zuh_tls_schannel.c
  step "S8: the slice in C on Schannel"
  ZU_TEST_TRACE=1 make -C ctest engine-sch CC="$cc"
  step "S8: scripted TLS servers on Schannel (#286)"
  make -C ctest tls-eof-sch CC="$cc"
  step "S8: the slice in C with R's compiler flags"
  make -C ctest clean
  ZU_TEST_TRACE=1 make -C ctest engine-sch CC="$cc" \
    BASE="-std=gnu2x -O2 -Wall -mfpmath=sse -msse2 -mstackrealign -I../src -I../src/vendor/picohttpparser -I../src/vendor/uriparser -I."
  step "S8: install, load, backend identity, the slice from R"
  R CMD INSTALL .
  Rscript --vanilla -e 'library(zuhttp); cat("loaded\n")'
  Rscript --vanilla -e 'library(zuhttp); cat("backend:", zu_tls_backend(), "\n"); stopifnot(identical(zu_tls_backend(), "schannel"))'
  Rscript --vanilla tools/ci/schannel-slice.R

  if $full; then
    step "Fuzz corpus replay (full profile)"
    make -C fuzz replay-run CC="$cc"
  fi
}

case "$os" in
  macos) macos ;;
  windows) windows ;;
  *) echo "::error::platform.sh has no checks for '$os'"; exit 1 ;;
esac
