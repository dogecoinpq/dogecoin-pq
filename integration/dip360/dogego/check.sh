#!/usr/bin/env bash
# Run only the named adapter test against a fixed, disposable source tree.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
pin=b254eba01df70de189f5686a8820f77e1150badf
repo="${1:?pass the DogeGo checkout root}"
[[ "$(git -C "$repo" rev-parse HEAD)" == "$pin" ]] || { echo "Unexpected DogeGo revision" >&2; exit 1; }
shift
work="$(mktemp -d)"
trap 'rm -rf -- "$work"' EXIT
# Exclude untracked files, local module edits and bundled application assets.
export GIT_INDEX_FILE="$work/index"
git -C "$repo" -c core.sparseCheckout=false read-tree "$pin"
git -C "$repo" ls-tree -r -z --name-only "$pin" -- core/{go.mod,go.sum,analytics,applog,chain,clock,consensus,mempool,pow,pqcrypto,primitives,secp256k1,store,third_party/go-falcon,version,wire} |
  git -C "$repo" checkout-index -z --stdin --prefix="$work/"
unset GIT_INDEX_FILE
export DIP360_VECTORS="$(cd "$here/../../../vectors" && pwd)"
export CGO_ENABLED=0 GOWORK=off GOTOOLCHAIN=local
cd "$work/core"
go test -mod=readonly -count=1 -v "$@" "$here/testdata/interop_test.go"
