package audit

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"strconv"
	"strings"
	"time"
)

const (
	// maxRPCResponseBytes bounds a single JSON-RPC response (32 MiB) to prevent memory DoS.
	maxRPCResponseBytes = 32 * 1024 * 1024
)

var (
	ErrDisallowedRPCMethod = errors.New("audit: RPC method is not on the read-only chain allowlist")
	ErrRPCFailure          = errors.New("audit: Dogecoin Core RPC error")
)

// allowedReadOnlyRPCMethods strictly restricts outbound RPC calls to public,
// non-wallet chain inspection methods. No wallet or private-key RPC can ever be invoked.
var allowedReadOnlyRPCMethods = map[string]bool{
	"getblockcount": true,
	"getblockhash":  true,
	"getblock":      true,
}

// RPCClient is a minimal, strictly read-only Dogecoin Core JSON-RPC client.
type RPCClient struct {
	endpoint string
	user     string
	pass     string
	http     *http.Client
}

// NewRPCClient constructs a read-only RPC client that refuses HTTP redirects
// (preventing Basic Auth credential leakage).
func NewRPCClient(endpoint, user, pass string, timeout time.Duration) (*RPCClient, error) {
	if strings.TrimSpace(endpoint) == "" {
		return nil, fmt.Errorf("%w: empty RPC endpoint", ErrInvalidInput)
	}
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	return &RPCClient{
		endpoint: endpoint,
		user:     user,
		pass:     pass,
		http: &http.Client{
			Timeout: timeout,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return errors.New("audit: HTTP redirects are disabled for RPC client")
			},
		},
	}, nil
}

type rpcRequest struct {
	JSONRPC string `json:"jsonrpc"`
	ID      string `json:"id"`
	Method  string `json:"method"`
	Params  []any  `json:"params"`
}

type rpcResponse struct {
	Result json.RawMessage `json:"result"`
	Error  *struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
	} `json:"error"`
}

// Call invokes a single allowlisted read-only JSON-RPC method.
func (c *RPCClient) Call(ctx context.Context, method string, params []any, dst any) error {
	if !allowedReadOnlyRPCMethods[method] {
		return fmt.Errorf("%w: %q", ErrDisallowedRPCMethod, method)
	}
	if params == nil {
		params = []any{}
	}
	body, err := json.Marshal(rpcRequest{
		JSONRPC: "1.0",
		ID:      "dogepq-audit",
		Method:  method,
		Params:  params,
	})
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.endpoint, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if c.user != "" || c.pass != "" {
		req.SetBasicAuth(c.user, c.pass)
	}

	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxRPCResponseBytes+1))
	if err != nil {
		return err
	}
	if len(raw) > maxRPCResponseBytes {
		return fmt.Errorf("%w: response exceeded %d bytes", ErrRPCFailure, maxRPCResponseBytes)
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%w: HTTP %d", ErrRPCFailure, resp.StatusCode)
	}

	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var rpcResp rpcResponse
	if err := dec.Decode(&rpcResp); err != nil {
		return fmt.Errorf("%w: decode response: %v", ErrRPCFailure, err)
	}
	if rpcResp.Error != nil {
		return fmt.Errorf("%w (%d): %s", ErrRPCFailure, rpcResp.Error.Code, rpcResp.Error.Message)
	}
	if dst != nil {
		rdec := json.NewDecoder(bytes.NewReader(rpcResp.Result))
		rdec.UseNumber()
		if err := rdec.Decode(dst); err != nil {
			return fmt.Errorf("%w: decode result: %v", ErrRPCFailure, err)
		}
	}
	return nil
}

type rpcBlockVerbose2 struct {
	Height int64 `json:"height"`
	Tx     []struct {
		TxID string `json:"txid"`
		Vin  []struct {
			Coinbase  string `json:"coinbase"`
			TxID      string `json:"txid"`
			Vout      uint32 `json:"vout"`
			ScriptSig *struct {
				Hex string `json:"hex"`
			} `json:"scriptSig"`
		} `json:"vin"`
		Vout []struct {
			Value        json.Number `json:"value"`
			ScriptPubKey struct {
				Hex string `json:"hex"`
			} `json:"scriptPubKey"`
		} `json:"vout"`
	} `json:"tx"`
}

// ScanBlockRange queries a read-only Dogecoin Core RPC node across [startHeight..endHeight]
// (if endHeight < 0, it scans up to the node's current getblockcount tip) and returns an
// aggregate exposure Report.
func ScanBlockRange(ctx context.Context, client *RPCClient, network string, startHeight, endHeight int64) (*Report, error) {
	if client == nil {
		return nil, fmt.Errorf("%w: nil RPC client", ErrInvalidInput)
	}
	if startHeight < 0 {
		return nil, fmt.Errorf("%w: start height must be >= 0", ErrInvalidInput)
	}
	if endHeight < -1 {
		return nil, fmt.Errorf("%w: end height must be -1 (tip) or >= 0", ErrInvalidInput)
	}
	if endHeight == -1 {
		var tip int64
		if err := client.Call(ctx, "getblockcount", nil, &tip); err != nil {
			return nil, err
		}
		endHeight = tip
	}
	if startHeight > endHeight {
		return nil, fmt.Errorf("%w: start height %d > end height %d", ErrInvalidInput, startHeight, endHeight)
	}

	aud := NewAuditor("rpc_block_range", network)
	for h := startHeight; h <= endHeight; h++ {
		var hash string
		if err := client.Call(ctx, "getblockhash", []any{h}, &hash); err != nil {
			return nil, err
		}
		var rb rpcBlockVerbose2
		// verbosity=2 returns full decoded transactions inline without calling getrawtransaction.
		if err := client.Call(ctx, "getblock", []any{hash, 2}, &rb); err != nil {
			return nil, err
		}
		if rb.Height != h {
			return nil, fmt.Errorf("%w: requested height %d but RPC returned block height %d", ErrRPCFailure, h, rb.Height)
		}
		blk := Block{
			Height:       rb.Height,
			Transactions: make([]Transaction, 0, len(rb.Tx)),
		}
		for _, rtx := range rb.Tx {
			tx := Transaction{
				TxID:    rtx.TxID,
				Inputs:  make([]TxInput, 0, len(rtx.Vin)),
				Outputs: make([]TxOutput, 0, len(rtx.Vout)),
			}
			for _, vin := range rtx.Vin {
				if vin.Coinbase != "" {
					tx.Inputs = append(tx.Inputs, TxInput{Coinbase: true})
					continue
				}
				sigHex := ""
				if vin.ScriptSig != nil {
					sigHex = vin.ScriptSig.Hex
				}
				tx.Inputs = append(tx.Inputs, TxInput{
					PrevTxID:     vin.TxID,
					PrevVout:     vin.Vout,
					ScriptSigHex: sigHex,
				})
			}
			for _, vout := range rtx.Vout {
				koinu, err := parseDOGEAmountToKoinu(vout.Value.String())
				if err != nil {
					return nil, fmt.Errorf("%w: tx %s value %q: %v", ErrInvalidInput, rtx.TxID, vout.Value.String(), err)
				}
				tx.Outputs = append(tx.Outputs, TxOutput{
					ValueKoinu:      koinu,
					ScriptPubKeyHex: vout.ScriptPubKey.Hex,
				})
			}
			blk.Transactions = append(blk.Transactions, tx)
		}
		if err := aud.ApplyBlock(blk); err != nil {
			return nil, err
		}
	}
	return aud.Report()
}

// parseDOGEAmountToKoinu converts an exact decimal DOGE string (e.g. "123.45678901")
// into exact uint64 koinu without float64 precision loss.
func parseDOGEAmountToKoinu(s string) (uint64, error) {
	s = strings.TrimSpace(s)
	if s == "" || strings.HasPrefix(s, "-") {
		return 0, errors.New("negative or empty DOGE amount")
	}
	// Handle scientific notation occasionally emitted by JSON serializers (e.g. 1e-08).
	if strings.ContainsAny(s, "eE") {
		f, err := strconv.ParseFloat(s, 64)
		if err != nil || f < 0 || math.IsNaN(f) || math.IsInf(f, 0) {
			return 0, errors.New("invalid scientific DOGE amount")
		}
		s = strconv.FormatFloat(f, 'f', 8, 64)
	}
	parts := strings.Split(s, ".")
	if len(parts) > 2 {
		return 0, errors.New("malformed decimal DOGE amount")
	}
	whole, err := strconv.ParseUint(parts[0], 10, 64)
	if err != nil {
		return 0, err
	}
	if whole > math.MaxUint64/KoinuPerDOGE {
		return 0, ErrKoinuOverflow
	}
	var frac uint64
	if len(parts) == 2 {
		fracStr := parts[1]
		if len(fracStr) > 8 {
			// Reject non-zero sub-koinu precision; allow trailing zeros.
			for _, ch := range fracStr[8:] {
				if ch != '0' {
					return 0, errors.New("amount has sub-koinu precision")
				}
			}
			fracStr = fracStr[:8]
		}
		fracStr += strings.Repeat("0", 8-len(fracStr))
		frac, err = strconv.ParseUint(fracStr, 10, 64)
		if err != nil {
			return 0, err
		}
	}
	return safeAddUint64(whole*KoinuPerDOGE, frac)
}
