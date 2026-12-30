#!/usr/bin/env bash
# Build a disposable Core overlay and compare it with the official Linux binary.
set -euo pipefail
if (( $# > 1 )) || [[ $# == 1 && $1 != --deep-hour ]]; then
  echo "Usage: run-linux.sh [--deep-hour]" >&2
  exit 2
fi
here="$(cd "$(dirname "$0")" && pwd)"
cd "$here/../../.."
[[ "$(uname -sm)" == 'Linux x86_64' ]] || { echo 'Requires Linux x86_64' >&2; exit 1; }
pkg-config --atleast-version=3.5 libcrypto || { echo 'OpenSSL 3.5+ required' >&2; exit 1; }
work="$(mktemp -d)"
echo "Build directory: $work"
fetch() {
  curl --fail --silent --show-error --location --retry 3 --proto '=https' --proto-redir '=https' \
    "https://github.com/dogecoin/dogecoin/releases/download/v${3:-1.14.9}/$1" -o "$work/$1"
  echo "$2  $work/$1" | sha256sum --check
}
fetch dogecoin-1.14.9.tar.gz d763b16c810d673b1fe84c2df0bd8f36feedfa0a5b31bb8a2dc5fdc8bb6dcb85
fetch dogecoin-1.14.9-x86_64-linux-gnu.tar.gz 4f227117b411a7c98622c970986e27bcfc3f547a72bef65e7d9e82989175d4f8
# SHA256SUMS.asc from the official v1.14.6 release.
fetch dogecoin-1.14.6-x86_64-linux-gnu.tar.gz fe9c9cdab946155866a5bd5a5127d2971a9eed3e0b65fb553fe393ad1daaebb0 1.14.6
tar -xzf "$work/dogecoin-1.14.6-x86_64-linux-gnu.tar.gz" -C "$work" dogecoin-1.14.6/bin/dogecoind
export DOGECOIND_HISTORICAL="$work/dogecoin-1.14.6/bin/dogecoind"
mkdir "$work/src"
tar -xzf "$work/dogecoin-1.14.9-x86_64-linux-gnu.tar.gz" -C "$work" dogecoin-1.14.9/bin/dogecoind
tar -xzf "$work/dogecoin-1.14.9.tar.gz" --strip-components=1 -C "$work/src"
(
  cd "$work/src"
  patch --batch --fuzz=0 -p1 < "$here/core.patch"
  patch --batch --fuzz=0 -p1 < "$here/custody.patch"
  cp "$here/pqregtest.h" src/rpc/
  patch --batch --fuzz=0 -p1 < "$here/dip360.patch"
  cp "$here/pqdual.h" "$here/pqdip360.h" src/
  cp "$here/pqnativehd.h" "$here/pqnative.h" "$here/pqwallet.h" "$here/pqcustody.h" "$here/pqhdwallet.h" "$here/pqhdderive.h" "$here/pqselection.h" src/wallet/
  CXXFLAGS="-O0 -g0 -std=c++14 -Wno-deprecated-declarations" \
    ./configure --enable-wallet --disable-tests --disable-bench --disable-zmq \
    --without-gui --without-miniupnpc --without-utils
  # Optimize the work proof loop for the 100k fixture without changing
  # the lightweight build flags for the rest of Core.
  printf '%s\n' 'crypto/libdogecoin_crypto_a-scrypt.o crypto/libdogecoin_crypto_a-scrypt-sse2.o: CXXFLAGS += -O2' |
    make -j"${JOBS:-3}" -C src -f Makefile -f - dogecoind
)
export DOGECOIND="$work/dogecoin-1.14.9/bin/dogecoind"
export DOGECOIND_WALLET="$DOGECOIND"
export DOGECOIND_PQ="$work/src/src/dogecoind"
export DOGECOIND_NATIVE_WALLET="$DOGECOIND_PQ"
if [[ ${1:-} == --deep-hour ]]; then
  DOGEPQ_DIP360_SOAK=deep-hour go test -race -count=1 -timeout=78m -v -run '^TestDIP360Soak$' ./integration/regtest | tee "$work/soak.log"
  # Reject a skipped test, an empty selection or the short default run.
  grep -Fq 'DIP360 soak: nodes=3 duration=1h' "$work/soak.log"
  grep -q '^--- PASS: TestDIP360Soak ' "$work/soak.log"
else
  fixture="$PWD/integration/dip360/core"
  make -C "$work/src/src" -f Makefile -f "$fixture/interop.mk" INTEROP_SRC="$fixture/interop.cpp" dip360-interop
  if [[ -n ${DIP360_DOGEGO:-} ]]; then
    DIP360_CORE_BENCH="$work/src/src/dip360-interop" bash integration/dip360/dogego/check.sh "$DIP360_DOGEGO" --relay
  else
    "$work/src/src/dip360-interop" vectors/dip360_interop.json vectors/dip360_digest.json --bench
  fi
  go test -run '^TestInteropTransaction$' -cpu=1 -bench=InteropVerify -benchtime=1s -count=1 ./pkg/dip360
  # One deadline covers the entire serial suite, including wallet recovery
  # and node teardown. The bulk sync fixture runs separately above.
  go test -race -count=1 -timeout=18m -v ./integration/regtest
  DOGEPQ_CPP_CHECKSIGPQ=1 go test -race -count=1 -v -run '^TestCppOpenSSLCheckSigPQ' ./pkg/checksigpq
fi
