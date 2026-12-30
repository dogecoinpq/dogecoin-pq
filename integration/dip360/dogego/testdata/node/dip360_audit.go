//go:build dip360regtest

package node

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/hex"
)

// A scrub checks persisted bytes against the last trusted in-process
// directory. It does not substitute for consensus replay on an unanchored
// open. Neither live cursors nor the writer's counters cross goroutines.
type auditResult struct {
	height  int
	receipt string
	err     error
}

func (d *regDB) startAudit(ctx context.Context) <-chan auditResult {
	snapshot := d.db.NewSnapshot()
	view := &regDB{view: snapshot, index: d.index, pool: d.pool, metaHash: d.metaHash}
	result := make(chan auditResult, 1)
	report := auditResult{height: view.index.height, receipt: hex.EncodeToString(d.seal[:])}
	go func() {
		report.err = view.scrub(ctx)
		if err := snapshot.Close(); err != nil && report.err == nil {
			report.err = err
		}
		result <- report
		close(result)
	}()
	return result
}

func (d *regDB) scrub(ctx context.Context) error {
	raw, err := d.get([]byte("M"), regMaxBlock)
	if err != nil {
		return err
	}
	got := indexHash([]byte("M"), raw)
	if subtle.ConstantTimeCompare(got[:], d.metaHash[:]) != 1 {
		return errState
	}
	n := 0
	if err := d.scan([]byte{'P'}, []byte{'Q'}, func(k, v []byte) error {
		if n >= len(d.pool) || !bytes.Equal(k, regKey('P', n)) || !bytes.Equal(v, d.pool[n]) {
			return errState
		}
		n++
		return nil
	}); err != nil || n != len(d.pool) {
		return errState
	}
	return d.scrubRows(ctx)
}

func (d *regDB) scrubRows(ctx context.Context) error {
	for i := range d.index.live.buckets {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if _, err := d.readBucket(i); err != nil {
			return err
		}
	}
	for i := range d.index.parents {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if _, err := d.shard(byte(i)); err != nil {
			return err
		}
	}
	r := regCursor{db: d}
	for i := 0; i < d.index.height; i++ {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if _, _, err := d.archived(i, &r); err != nil {
			return err
		}
	}
	return nil
}
