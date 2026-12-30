// Package regtest exercises isolated Core daemons with independent data directories.
package regtest

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/dogecoinpq/dogecoin-pq/pkg/address"
	"github.com/dogecoinpq/dogecoin-pq/pkg/audit"
	"github.com/dogecoinpq/dogecoin-pq/pkg/migration"
	"github.com/dogecoinpq/dogecoin-pq/pkg/pqc"
	"github.com/dogecoinpq/dogecoin-pq/pkg/txv3"
)

type node struct {
	child      *exec.Cmd
	url, auth  string
	peer       string
	backupDir  string
	walletFile string
	done       <-chan error
	stopped    bool
	client     *http.Client
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

func (e *rpcError) Error() string { return fmt.Sprintf("Core RPC error %d", e.Code) }

// Only the test harness controls this fresh node. The audit client retains its
// production read-only method allowlist.
func (n *node) call(method string, dst any, args ...any) error {
	if args == nil {
		args = []any{}
	}
	payload, err := json.Marshal(map[string]any{"id": 1, "method": method, "params": args})
	if err != nil {
		return err
	}
	req, err := http.NewRequest(http.MethodPost, n.url, bytes.NewReader(payload))
	if err != nil {
		return err
	}
	req.SetBasicAuth("regtest", n.auth)
	req.Header.Set("Content-Type", "application/json")
	resp, err := n.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	var envelope struct {
		Result json.RawMessage
		Error  *rpcError
	}
	if err := json.NewDecoder(resp.Body).Decode(&envelope); err != nil {
		return err
	}
	if envelope.Error != nil {
		return envelope.Error
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("unexpected HTTP %d", resp.StatusCode)
	}
	if dst == nil {
		return nil
	}
	return json.Unmarshal(envelope.Result, dst)
}

func (n *node) must(t *testing.T, method string, dst any, args ...any) {
	t.Helper()
	if err := n.call(method, dst, args...); err != nil {
		t.Fatalf("%s: %v", method, err)
	}
}

func startCore(t *testing.T) *node {
	t.Helper()
	bin := os.Getenv("DOGECOIND")
	if bin == "" {
		t.Skip("set DOGECOIND to the path of an unmodified Dogecoin Core 1.14.9 daemon")
	}
	return launchCore(t, bin, false)
}

func launchCore(t *testing.T, bin string, enablePQ bool) *node {
	t.Helper()
	return startNode(t, bin, options{pq: enablePQ})
}

type options struct {
	bulkIndex                          bool
	dipLimits, dipDynamic, dipScale    bool
	dipPersist                         bool
	strippedRPC, benchLog              bool
	dipVersion                         int
	pq, dual, listen, standard         bool
	wallet                             bool
	nativePreview, custody, hdPayments bool
	multiDual, zeroDust                bool
	restore                            *node
	savedBackup                        bool // reuse the pre-signing snapshot without taking another backup
	historical                         bool
}

func startNode(t *testing.T, bin string, opts options) *node {
	t.Helper()
	if !filepath.IsAbs(bin) {
		t.Fatal("Core daemon must be an absolute executable path")
	}
	dir := t.TempDir()
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := listener.Addr().(*net.TCPAddr).Port
	var peer string
	if opts.listen {
		p, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			listener.Close()
			t.Fatal(err)
		}
		peer = p.Addr().String()
		if err := p.Close(); err != nil {
			listener.Close()
			t.Fatal(err)
		}
	}
	if err := listener.Close(); err != nil {
		t.Fatal(err)
	}
	n := &node{
		peer: peer,
		url:  fmt.Sprintf("http://127.0.0.1:%d", port),
		auth: rand.Text(),
		client: &http.Client{
			Timeout:       10 * time.Second,
			Transport:     &http.Transport{Proxy: nil},
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}
	// Fresh per-test authentication. Do not inherit a user configuration or wallet.
	if err := os.WriteFile(filepath.Join(dir, "dogecoin.conf"), []byte("rpcuser=regtest\nrpcpassword="+n.auth+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(bin,
		"-datadir="+dir, "-regtest", "-server",
		"-listenonion=0", "-dns=0", "-connect=0", "-dnsseed=0", "-discover=0", "-upnp=0",
		"-rpcbind=127.0.0.1", fmt.Sprintf("-rpcport=%d", port),
	)
	if opts.wallet {
		// Only brand new test directories. Never accept a user wallet path.
		n.backupDir = t.TempDir()
		n.walletFile = filepath.Join(dir, "regtest", "wallet.dat")
		cmd.Args = append(cmd.Args, "-backupdir="+n.backupDir, "-keypool=10")
		if opts.restore != nil {
			if opts.restore.backupDir == "" {
				t.Fatal("expected a disposable wallet node")
			}
			if !opts.restore.stopped && !opts.savedBackup {
				opts.restore.must(t, "backupwallet", nil, backupName)
			}
			chainDir := filepath.Join(dir, "regtest")
			if err := os.Mkdir(chainDir, 0700); err != nil {
				t.Fatal(err)
			}
			if err := os.Rename(filepath.Join(opts.restore.backupDir, backupName), filepath.Join(chainDir, "wallet.dat")); err != nil {
				t.Fatal(err)
			}
		}
	} else {
		cmd.Args = append(cmd.Args, "-disablewallet")
	}
	if opts.listen {
		cmd.Args = append(cmd.Args, "-listen=1", "-bind="+peer, "-onlynet=ipv4")
	} else {
		cmd.Args = append(cmd.Args, "-listen=0")
	}
	if opts.bulkIndex {
		// Only the isolated bulk fixture skips Core's quadratic debug
		// index walk. Keep all block validity and mempool checks enabled.
		cmd.Args = append(cmd.Args, "-checkblockindex=0")
	}
	if opts.benchLog {
		cmd.Args = append(cmd.Args, "-debug=bench")
	}
	if opts.strippedRPC {
		cmd.Args = append(cmd.Args, "-rpcserialversion=0")
	}
	if opts.standard {
		cmd.Args = append(cmd.Args, "-acceptnonstdtxn=0")
	}
	if opts.zeroDust {
		cmd.Args = append(cmd.Args, "-harddustlimit=0", "-dustlimit=0", "-discardthreshold=0")
	}
	if opts.multiDual {
		cmd.Args = append(cmd.Args, "-pqmultidual=1")
	}
	if opts.hdPayments {
		cmd.Args = append(cmd.Args, "-pqhdwallet=1")
	}
	if opts.custody {
		cmd.Args = append(cmd.Args, "-pqwalletcustody=1")
	}
	if opts.nativePreview {
		cmd.Args = append(cmd.Args, "-pqwalletpreview=1")
	}
	if opts.dual {
		cmd.Args = append(cmd.Args, "-pqdual=1")
	}
	if opts.dipPersist {
		cmd.Args = append(cmd.Args, "-pqdip360persist=1")
	}
	if opts.dipScale {
		cmd.Args = append(cmd.Args, "-pqdip360scale=1")
	}
	if opts.dipDynamic {
		cmd.Args = append(cmd.Args, "-pqdip360dynamic=1")
	}
	if opts.dipLimits {
		cmd.Args = append(cmd.Args, "-pqdip360limits=1")
	}
	if opts.dipVersion != 0 {
		cmd.Args = append(cmd.Args, "-pqdip360=1")
		if opts.dipVersion == 2 {
			cmd.Args = append(cmd.Args, "-pqdip360v2=1")
		}
	}
	if opts.pq {
		cmd.Args = append(cmd.Args, "-pqregtest=1")
	}
	cmd.Env = []string{"HOME=" + dir, "LANG=C"}
	return runTestNode(t, n, cmd, opts.historical, 0)
}

func runTestNode(t *testing.T, n *node, cmd *exec.Cmd, historical bool, height int) *node {
	t.Helper()
	n.child = cmd
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	n.done = done
	go func() { done <- cmd.Wait(); close(done) }()
	ready := false
	t.Cleanup(func() {
		defer n.client.CloseIdleConnections()
		if n.stopped {
			return
		}
		if ready {
			if err := n.call("stop", nil); err != nil {
				t.Errorf("stop private test daemon: %v", err)
			}
		} else {
			_ = cmd.Process.Kill()
		}
		select {
		case err := <-done:
			if ready && err != nil {
				t.Errorf("Core exit: %v", err)
			}
		case <-time.After(15 * time.Second):
			_ = cmd.Process.Kill()
			<-done
			t.Error("test daemon did not exit")
		}
	})
	deadline := time.Now().Add(60 * time.Second)
	for time.Now().Before(deadline) {
		select {
		case err := <-done:
			t.Fatalf("private daemon exited during startup: %v", err)
		default:
		}
		var info struct {
			Chain  string
			Blocks int
		}
		if n.call("getblockchaininfo", &info) == nil {
			if info.Chain != "regtest" || info.Blocks != height {
				t.Fatal("unexpected regtest chain height")
			}
			ready = true
			var network struct {
				Version     int
				Connections int
			}
			n.must(t, "getnetworkinfo", &network)
			wantVersion := 1140900
			if historical {
				wantVersion = 1140600
			}
			if network.Version != wantVersion || network.Connections != 0 {
				t.Fatalf("expected isolated Core %d, got version %d with %d peers", wantVersion, network.Version, network.Connections)
			}
			return n
		}
		time.Sleep(150 * time.Millisecond)
	}
	t.Fatal("Core failed to become ready")
	return nil
}

func TestCoreRegtest(t *testing.T) {
	n := startCore(t)
	client, err := audit.NewRPCClient(n.url, "regtest", n.auth, 15*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	check := func(height int64) {
		t.Helper()
		var stats struct {
			Height int64
			Txouts uint64
			Total  json.Number `json:"total_amount"`
		}
		n.must(t, "gettxoutsetinfo", &stats)
		report, err := audit.ScanBlockRange(context.Background(), client, "regtest", 0, -1)
		if err != nil {
			t.Fatal(err)
		}
		if stats.Height != height || report.EndHeight != height || report.BlocksScanned != uint64(height+1) || report.TotalUTXOs != stats.Txouts || report.TotalDOGE != stats.Total.String() {
			t.Fatalf("height %d: audit (%d,%s), Core (%d,%s)", height, report.TotalUTXOs, report.TotalDOGE, stats.Txouts, stats.Total)
		}
		t.Logf("height %d: %d UTXOs and %s DOGE agree with Core", height, stats.Txouts, report.TotalDOGE)
	}
	check(0)
	// A public regtest P2PKH destination. No wallet or spend keys are involved.
	const destination = "mipcBbFg9gMiCh81Kj8tqqdgoZub1ZJRfn"
	var blocks []string
	n.must(t, "generatetoaddress", &blocks, 3, destination)
	if len(blocks) != 3 {
		t.Fatal("expected three mined blocks")
	}
	check(3)
	n.must(t, "invalidateblock", nil, blocks[2])
	check(2)
	var alternate []string
	n.must(t, "generatetoaddress", &alternate, 2, "mk2QpYatsKicvFVuTAQLBryyccRXMUaGHP")
	if len(alternate) != 2 || alternate[0] == blocks[2] {
		t.Fatal("missing alternate branch")
	}
	check(4)
	t.Run("v3-decoder-boundary", func(t *testing.T) { checkWire(t, n) })
}

func checkWire(t *testing.T, n *node) {
	kp, err := pqc.GenerateKey(pqc.AlgMLDSA44)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(kp.PrivateKey)
	var result struct{ IsValid bool }
	n.must(t, "validateaddress", &result, blockRewardDestination)
	if !result.IsValid {
		t.Fatal("stock Regtest address not recognized")
	}
	for _, net := range []address.Network{address.Mainnet, address.Testnet, address.Regtest} {
		addr, err := address.EncodeP2PQH(net, kp.Algorithm, kp.PublicKey)
		if err != nil {
			t.Fatal(err)
		}
		n.must(t, "validateaddress", &result, addr)
		if result.IsValid {
			t.Fatal("stock wallet unexpectedly accepts a draft address")
		}
	}
	// Compare against the exact same checksum-valid synthetic legacy destinations.
	dest, err := address.EncodeP2PQH(address.Regtest, kp.Algorithm, kp.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		legacy   string
		accepted bool
	}{
		{"D597kHXGdkwkryF9oGhz9Bp1ypTpD1u99Z", false},
		{"9rSHsR8xxKEkKW8Tbv3SGBdiwnQGWZ4bdM", false},
		{"nUCBUJGBZjQUjwpLq6MSPbQKDgr7DPLQiL", false},
		{"mfWyW5fc9NUj75YAnFgoRLrjxgLDn2MMth", true},
		{"2MsFFCK16VhsCcvPXruztdzzcTZEQCbNKjJ", true},
	} {
		var info struct{ IsValid bool }
		n.must(t, "validateaddress", &info, tc.legacy)
		_, err := migration.BuildCommitment(migration.Intent{
			LegacyAddress: tc.legacy, DestPQAddress: dest,
			UTXO: migration.UTXORef{TxID: fmt.Sprintf("%064x", 1)}, SaltHex: fmt.Sprintf("%064x", 2),
		})
		if info.IsValid != tc.accepted || (err == nil) != info.IsValid {
			t.Fatalf("legacy %s, Regtest Core accepts=%v, migration error=%v", tc.legacy, info.IsValid, err)
		}
	}
	t.Log("five legacy P2PKH/P2SH version checks agree with stock Regtest")
	t.Log("stock Core accepts legacy Regtest P2PKH and rejects dq, tdq and rdq P2PQH")
	h, err := address.PubKeyHash(kp.Algorithm, kp.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	spk, err := txv3.P2PQHScriptPubKey(kp.Algorithm, h)
	if err != nil {
		t.Fatal(err)
	}
	// Synthetic prevout, never broadcast. This checks codec interoperability only.
	prev := []txv3.TxOut{{ValueKoinu: 1000, ScriptPubKey: spk}}
	tx := &txv3.Tx{
		Version: txv3.Version3,
		Inputs:  []txv3.TxIn{{PrevTxID: [32]byte{1}, Sequence: 0xffffffff}},
		Outputs: []txv3.TxOut{{ValueKoinu: 900, ScriptPubKey: spk}},
	}
	if err := txv3.SignP2PQHInput(tx, prev, 0, address.Regtest, txv3.SigHashAll, kp); err != nil {
		t.Fatal(err)
	}
	full, err := tx.SerializeFull()
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := txv3.DeserializeFull(full)
	if err != nil {
		t.Fatal(err)
	}
	if err := txv3.VerifyAllP2PQHInputs(decoded, prev, address.Regtest); err != nil {
		t.Fatal(err)
	}
	stripped, err := tx.SerializeStripped()
	if err != nil {
		t.Fatal(err)
	}
	id, err := tx.TxID()
	if err != nil {
		t.Fatal(err)
	}
	slices.Reverse(id[:])
	var legacy struct {
		TxID    string
		Version int
	}
	n.must(t, "decoderawtransaction", &legacy, hex.EncodeToString(stripped))
	if legacy.Version != 3 || legacy.TxID != hex.EncodeToString(id[:]) {
		t.Fatal("stripped transaction identity mismatch")
	}
	err = n.call("decoderawtransaction", nil, hex.EncodeToString(full))
	if e, ok := err.(*rpcError); !ok || e.Code != -22 {
		t.Fatalf("expected Core decoding error -22 for extended serialization, got %v", err)
	}
	t.Log("Go verified the signed fixture, Core matched the stripped txid and rejected extended bytes (-22)")
}
