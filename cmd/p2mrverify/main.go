// Command p2mrverify checks public Regtest data offline. It does not sign,
// contact a node, or decide if a transaction belongs in a block.
package main

import (
	"bufio"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"

	"github.com/dogecoinpq/dogecoin-pq/pkg/address"
	"github.com/dogecoinpq/dogecoin-pq/pkg/p2mr"
)

var errInput = errors.New("expected a Regtest address or a height, public transaction and trusted prevout rows")

func run(input io.Reader, out io.Writer) error {
	// One hex transaction and at most one short coin row per allowed input.
	c := &io.LimitedReader{R: input, N: 2*p2mr.MaxWireBytes + 180*p2mr.MaxInputs + 128}
	scan := bufio.NewScanner(c)
	scan.Buffer(nil, 2*p2mr.MaxWireBytes+32)
	if !scan.Scan() {
		return errInput
	}
	header := strings.Fields(scan.Text())
	if len(header) != 2 {
		return errInput
	}
	if header[0] == "address" {
		root, e := address.DecodeP2MRRegtest(header[1])
		if e != nil || scan.Scan() || scan.Err() != nil || c.N == 0 {
			return errInput
		}
		_, err := fmt.Fprintf(out, "Regtest envelope only, script 5220%x\n", root)
		return err
	}
	height, e := strconv.ParseUint(header[0], 10, 32)
	if e != nil || len(header[1]) > 2*p2mr.MaxWireBytes {
		return errInput
	}
	raw, e := hex.DecodeString(header[1])
	if e != nil {
		return errInput
	}
	coins := make(map[p2mr.OutPoint]p2mr.Coin)
	for scan.Scan() {
		if len(scan.Bytes()) > 180 || len(coins) >= p2mr.MaxInputs {
			return errInput
		}
		row := strings.Fields(scan.Text())
		if len(row) != 3 || len(row[0]) != 72 || len(row[2]) != 68 {
			return errInput
		}
		var p p2mr.OutPoint
		if _, e = hex.Decode(p[:], []byte(row[0])); e != nil {
			return errInput
		}
		if _, exists := coins[p]; exists {
			return errInput
		}
		amount, e := strconv.ParseUint(row[1], 10, 64)
		if e != nil {
			return errInput
		}
		script, e := hex.DecodeString(row[2])
		if e != nil {
			return errInput
		}
		coins[p] = p2mr.Coin{Koinu: amount, Script: script}
	}
	if scan.Err() != nil || c.N == 0 {
		return errInput
	}
	verified, e := p2mr.VerifyRegtest(raw, coins, uint32(height))
	if e != nil {
		return e
	}
	if len(coins) != len(verified.Policies) {
		return errInput
	}
	_, err := fmt.Fprintf(out, "Regtest signatures verified against supplied prevouts, policies %s, units %d, fee %d koinu\n", strings.Join(verified.Policies, ","), verified.Units, verified.FeeKoinu)
	return err
}
func main() {
	if len(os.Args) != 1 {
		fmt.Fprintln(os.Stderr, errInput)
		os.Exit(2)
	}
	if err := run(os.Stdin, os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
