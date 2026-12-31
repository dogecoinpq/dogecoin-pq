#!/usr/bin/env bash
# Build against immutable public inputs without running upstream build scripts.
set -euo pipefail
umask 077
if [[ $# != 2 && $# != 3 ]]; then
  echo "Usage: bash integration/p2mr/check.sh DOGEGO_REPO DOGECOIN_REPO [OUTPUT_BINARY]" >&2
  exit 2
fi
provider=56d9bc7100b82301e30401bd14d7a2d1eb1e6281
corpus=81441b3a9481fd1d97af91a5ca21da510f96632c
if [[ $# == 3 && "$3" != /* ]]; then
  echo "Output path must be absolute" >&2
  exit 2
fi
if [[ $# == 3 && ( -e "$3" || -L "$3" ) ]]; then
  echo "Choose a new output path" >&2
  exit 2
fi
src="$(cd "$1" && pwd)"
vectors="$(cd "$2" && pwd)"
work="$(mktemp -d)"
trap 'rm -rf -- "$work"' EXIT
work="$(cd "$work" && pwd)"
export GIT_NO_REPLACE_OBJECTS=1 GOWORK=off GOTOOLCHAIN=local
cd "$(dirname "$0")/../.."
# Check out only the three provider directories. A whole-tree archive
# can hydrate unrelated blobs even in a filtered clone.
(
  export GIT_INDEX_FILE="$work/index"
  git -C "$src" -c core.sparseCheckout=false read-tree "$provider"
  git -C "$src" ls-tree -rz --name-only "$provider" -- \
    core/pqcrypto/shrincs core/pqcrypto/falconpadded core/third_party/go-falcon |
    git -C "$src" --work-tree="$work" checkout-index -z --stdin --prefix="$work/"
)
printf 'module dogego\n\ngo 1.25.0\n' > "$work/core/go.mod"
cp go.mod go.sum "$work/"
mod="$work/go.mod"
go mod edit -modfile="$mod" -require=dogego@v0.0.0 -replace="dogego=$work/core" \
  -require=github.com/nullun/go-falcon@v0.0.0 \
  -replace="github.com/nullun/go-falcon=$work/core/third_party/go-falcon"
for suite in p2mr pstb; do
  git -C "$vectors" show "$corpus:wallet-vectors/$suite.json" > "$work/$suite.json"
done
export P2MR_VECTORS="$work"
flags=(-mod=readonly -modfile="$mod" -tags=p2mrinterop)
go vet "${flags[@]}" ./pkg/p2mr ./cmd/p2mrverify
go test "${flags[@]}" -race -count=1 -v ./pkg/p2mr ./cmd/p2mrverify
go build "${flags[@]}" -o "${3:-$work/p2mrverify}" ./cmd/p2mrverify
