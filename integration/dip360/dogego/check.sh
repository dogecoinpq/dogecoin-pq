#!/usr/bin/env bash
# Run isolated tests against a fixed, disposable source tree.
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
export DIP360_VECTORS="$(cd "$here/../../../vectors" && pwd)"
cp "$here/testdata/consensus/dip360_regtest.go" "$work/core/consensus/"
relay=false
if [[ ${1:-} == --relay ]]; then
  : "${DOGECOIND_PQ:?requires the Regtest overlay daemon}"
  # The node package imports its UI even for a headless build. Select
  # tracked dependencies from the pin, excluding extension distributions.
  git -C "$repo" -c core.sparseCheckout=false ls-files -z -- \
    core/{DIPs,autostart,blockstats,bloom,childproc,config,diskspace,docs,extensions,founder,httptls,ibdconvergence,launch,mempressure,mining,netfw,node,offlinegate,operational,p2p,pools,rpc,runner,signer,ui,wallet,walletmigration,zmqnotify} \
    ':!core/extensions/catalog/*/dist/*' ':!core/node/*_test.go' |
    git -C "$repo" checkout-index -z --stdin --prefix="$work/"
  cp "$here/testdata/store/"dip360_*.go "$work/core/store/"
  cp "$here/testdata/node/"dip360_*.go "$work/core/node/"
  relay=true
  shift
fi
unset GIT_INDEX_FILE
(
  export CGO_ENABLED=0 GOWORK=off GOTOOLCHAIN=local
  if [[ -n ${DIP360_GOMODCACHE:-} ]]; then export GOMODCACHE="$DIP360_GOMODCACHE"; fi
  cd "$work/core"
  tests=("$here/testdata/interop_test.go" "$here/testdata/native_test.go" "$here/testdata/peer_test.go")
  go vet -mod=readonly -tags=dip360regtest "${tests[@]}"
  go test -mod=readonly -tags=dip360regtest -count=1 -v "$@" "${tests[@]}"
  if "$relay"; then
    go vet -mod=readonly -tags=dip360regtest ./node ./store
    go vet -mod=readonly -tags=dip360regtest "$here/testdata/full/main.go" "$here/testdata/full/main_test.go"
    go test -mod=readonly -tags=dip360regtest -count=1 -v -run '^TestDIP360(StagedFork|WitnessTree|LegacyPreflight|Checkpoint|Database|NativeRows|PeerRecovery|PagedIndex|Disk|Resume|Compact|StreamRecovery|PeerRotation|EqualHeightOrder|PageBoundary|Advance|LongChainLimits)$' ./node | tee "$work/state.log"
    for name in StagedFork WitnessTree LegacyPreflight Checkpoint Database NativeRows PeerRecovery PagedIndex Disk Resume Compact StreamRecovery PeerRotation EqualHeightOrder PageBoundary Advance LongChainLimits; do
      grep -q "^--- PASS: TestDIP360$name " "$work/state.log"
    done
    go test -mod=readonly -tags=dip360regtest -count=1 -v "$here/testdata/full/main.go" "$here/testdata/full/main_test.go" | tee "$work/heap.log"
    grep -q "^--- PASS: TestPeerHeapPolicy " "$work/heap.log"
    go build -mod=readonly -tags=dip360regtest -o "$work/chain-node" "$here/testdata/full/main.go"
    go test -mod=readonly -tags=dip360regtest -c -o "$work/peer" "${tests[@]}"
  fi
)
if "$relay"; then
  cd "$here/../../.."
  if [[ -n ${DIP360_CORE_BENCH:-} ]]; then
    for round in 1 2 3 4 5; do
      echo "DIP360 matched round $round"
      "$DIP360_CORE_BENCH" vectors/dip360_interop.json vectors/dip360_digest.json --bench | tee "$work/core.log"
      "$work/peer" -test.run='^$' -test.cpu=1 -test.bench='^BenchmarkDogeGo(RoundTrip|DecodedVerify)$' -test.benchtime=1000x | tee "$work/go.log"
      grep -Eq '^CoreDecodedVerify +1000 +[0-9]+ ns/op' "$work/core.log"
      grep -Eq '^BenchmarkDogeGoDecodedVerify[[:space:]]+1000[[:space:]]+' "$work/go.log"
    done
  fi
  stream_timeout=35m
  if [[ ${DIP360_DEEP_MILLION:-} == 1 ]]; then stream_timeout=320m; fi
  DIP360_CHAIN_NODE="$work/chain-node" \
    go test -race -parallel=2 -count=1 -timeout="$stream_timeout" -v -run '^TestDIP360DogeGoStream$' ./integration/regtest | tee "$work/stream.log"
  grep -q '^--- PASS: TestDIP360DogeGoStream ' "$work/stream.log"
  mixed_timeout=35m
  if [[ ${DIP360_MIXED_MILLION:-} == 1 ]]; then mixed_timeout=450m; fi
  DIP360_CHAIN_NODE="$work/chain-node" \
    go test -race -count=1 -timeout="$mixed_timeout" -v -run '^TestDIP360DogeGoMixed$' ./integration/regtest | tee "$work/mixed.log"
  grep -q '^--- PASS: TestDIP360DogeGoMixed ' "$work/mixed.log"
  burst_timeout=45m
  if [[ ${DIP360_BURST_MILLION:-} == 1 ]]; then burst_timeout=1150m; fi
  DIP360_CHAIN_NODE="$work/chain-node" \
    go test -race -count=1 -timeout="$burst_timeout" -v -run '^TestDIP360DogeGoBursts$' ./integration/regtest | tee "$work/bursts.log"
  grep -q '^--- PASS: TestDIP360DogeGoBursts ' "$work/bursts.log"
  reorg_timeout=75m
  if [[ ${DIP360_BURST_REORG_MILLION:-} == 1 ]]; then reorg_timeout=1800m; fi
  DIP360_CHAIN_NODE="$work/chain-node" \
    go test -race -parallel=2 -count=1 -timeout="$reorg_timeout" -v -run '^TestDIP360DogeGoBurstReorg$' ./integration/regtest | tee "$work/burst-reorg.log"
  grep -q '^--- PASS: TestDIP360DogeGoBurstReorg ' "$work/burst-reorg.log"
  if [[ ${DIP360_DENSE:-} == 1 ]]; then
    DIP360_CHAIN_NODE="$work/chain-node" \
      go test -race -count=1 -timeout=120m -v -run '^TestDIP360DogeGoDense$' ./integration/regtest | tee "$work/dense.log"
    grep -q '^--- PASS: TestDIP360DogeGoDense ' "$work/dense.log"
  fi
  if [[ ${DIP360_SOAK:-} == 1 || ${DIP360_SOAK:-} == 2 || ${DIP360_SOAK:-} == 3 ]]; then
    soak_timeout=175m
    if [[ ${DIP360_SOAK:-} == 3 ]]; then soak_timeout=245m; fi
    DIP360_CHAIN_NODE="$work/chain-node" \
      go test -race -count=1 -timeout="$soak_timeout" -v -run '^TestDIP360DogeGoSoak$' ./integration/regtest | tee "$work/soak.log"
    grep -q '^--- PASS: TestDIP360DogeGoSoak ' "$work/soak.log"
  fi
  if [[ ${DIP360_MILLION:-} == 1 ]]; then
    DIP360_CHAIN_NODE="$work/chain-node" \
      go test -race -count=1 -timeout=180m -v -run '^TestDIP360DogeGoMillion$' ./integration/regtest | tee "$work/million.log"
    grep -q '^--- PASS: TestDIP360DogeGoMillion ' "$work/million.log"
  fi
  DIP360_CHAIN_NODE="$work/chain-node" \
    go test -race -count=1 -timeout=40m -v -run '^TestDIP360DogeGoHundredThousand$' ./integration/regtest | tee "$work/scale.log"
  grep -q '^--- PASS: TestDIP360DogeGoHundredThousand ' "$work/scale.log"
  DIP360_PEER="$work/peer" DIP360_CHAIN_NODE="$work/chain-node" \
    go test -race -count=1 -timeout=20m -v -run '^TestDIP360DogeGo(Relay|Chain|Recovery|Thousand)$' ./integration/regtest | tee "$work/relay.log"
  grep -q '^--- PASS: TestDIP360DogeGoChain ' "$work/relay.log"
  grep -q '^--- PASS: TestDIP360DogeGoRecovery ' "$work/relay.log"
  grep -q '^--- PASS: TestDIP360DogeGoThousand ' "$work/relay.log"
  grep -q '^--- PASS: TestDIP360DogeGoRelay ' "$work/relay.log"
fi
