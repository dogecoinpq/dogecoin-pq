package main

import (
	"bufio"
	"fmt"
	"io"
	"math"
	"strings"

	"github.com/dogecoinpq/dogecoin-pq/pkg/migration"
)

func dogeAmount(k int64) string {
	if k < 0 {
		return "invalid amount"
	}
	return fmt.Sprintf("%d.%08d DOGE", k/100000000, k%100000000)
}

// Render only locally validated fields. Neither the session pipe nor JSON
// pasted into it can advance the terminal wizard.
func walletWizard(src io.Reader, dst io.Writer, r migration.WalletReview) bool {
	if len(r.Batches) == 0 || len(r.PlanID) != 64 || r.Transfer <= 0 || r.Fee <= 0 || r.Fee > r.MaxFee || r.MaxFee > migration.MaxWalletFeeKoinu || r.Transfer > math.MaxInt64-r.Fee || r.Rate <= 0 {
		return false
	}
	input := bufio.NewScanner(src)
	input.Buffer(make([]byte, 128), 128)
	sources := map[string]bool{}
	count := 0
	for _, b := range r.Batches {
		if b.Transfer <= 0 || b.Fee <= 0 || b.Fee > r.Fee || b.Transfer > r.Transfer {
			return false
		}
		for _, v := range b.Inputs {
			if v.Value <= 0 {
				return false
			}
		}
		sources[b.Source] = true
		count += len(b.Inputs)
	}
	rate := "6-block estimate with policy floors"
	if r.Fallback {
		rate = "policy floors only (no estimate)"
	}
	for page := 0; ; {
		var screen strings.Builder
		line := func(format string, a ...any) { fmt.Fprintf(&screen, "  "+format+"\n", a...) }
		line("")
		line("DOGECOIN PQ    /    REGTEST ONLY                         %02d / %02d", page+1, len(r.Batches)+2)
		line("----------------------------------------------------------------")
		switch page {
		case 0:
			line("[1] Overview       2  Transfers       3  Confirm")
			line("")
			line("%d legacy addresses   %d inputs   %d transactions", len(sources), count, len(r.Batches))
			line("Confirmed spendable P2PKH only. Locked or pending funds can remain.")
			line("Chain tip")
			line("%s", r.Tip)
			line("")
			line("  Legacy total    %23s", dogeAmount(r.Transfer+r.Fee))
			line("  Network fees  - %23s", dogeAmount(r.Fee))
			line("  To new wallet   %23s", dogeAmount(r.Transfer))
			line("  Fee limit       %23s", dogeAmount(r.MaxFee))
			line("%s per kB", dogeAmount(r.Rate))
			line("%s", rate)
		case len(r.Batches) + 1:
			line(" 1  Overview       2  Transfers      [3] Confirm")
			line("")
			line("Move %s in %d transactions", dogeAmount(r.Transfer), len(r.Batches))
			line("Total fees %s", dogeAmount(r.Fee))
			line("Each new key must pass active and restored wallet checks.")
			line("Submissions can partially succeed. Reconcile every ID before retry.")
			line("Keep both backups. Old addresses can still receive payments.")
			line("")
			line("Plan")
			line("%s", r.PlanID)
			line("Type MOVE %s to approve this plan, b to go back.", r.PlanID[:12])
		default:
			b := r.Batches[page-1]
			line(" 1  Overview      [2] Transfers       3  Confirm")
			line("")
			line("Transfer %d of %d    |    No legacy change", page, len(r.Batches))
			line("From  %s", b.Source)
			for _, in := range b.Inputs {
				line("  %s:%d", in.TxID, in.Vout)
				line("  %s", dogeAmount(in.Value))
			}
			line("To    account %d / receive %d", b.Account, b.Index)
			line("%s", b.Destination)
			line("Send  %s    Fee  %s", dogeAmount(b.Transfer), dogeAmount(b.Fee))
		}
		line("----------------------------------------------------------------")
		if page == 0 {
			line("n  Next     q  Cancel")
		} else if page <= len(r.Batches) {
			line("n  Next     b  Back     q  Cancel")
		}
		screen.WriteString("  > ")
		if n, err := io.WriteString(dst, screen.String()); err != nil || n != screen.Len() || !input.Scan() {
			return false
		}
		switch answer := input.Text(); {
		case answer == "n" && page <= len(r.Batches):
			page++
		case answer == "b":
			page = max(0, page-1)
		case page == len(r.Batches)+1 && answer == "MOVE "+r.PlanID[:12]:
			return true
		default:
			return false
		}
	}
}
