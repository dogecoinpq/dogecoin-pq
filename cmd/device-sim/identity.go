//go:build linux || darwin

package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"

	"github.com/dogecoinpq/dogecoin-pq/pkg/psbtpq"
)

func wrappingKey(r io.Reader) ([]byte, error) {
	key, err := io.ReadAll(io.LimitReader(r, 33))
	if err != nil || len(key) != 32 {
		clear(key)
		return nil, errProcess
	}
	return key, nil
}

func signerIdentity(dir string, r io.Reader) (*psbtpq.SimulatorIdentity, psbtpq.DevicePin, error) {
	if dir == "" {
		return psbtpq.NewSimulatorIdentity()
	}
	k, err := wrappingKey(r)
	if err != nil {
		return nil, psbtpq.DevicePin{}, err
	}
	defer clear(k)
	return psbtpq.RestoreIdentity(dir, k)
}

func exportPin(action, dir string, r io.Reader, out, screen io.Writer) error {
	if dir == "" {
		return errProcess
	}
	var pin psbtpq.DevicePin
	if action == "provision" {
		k, err := wrappingKey(r)
		if err != nil {
			return err
		}
		defer clear(k)
		pin, err = psbtpq.ProvisionIdentity(dir, k)
		if err != nil {
			return err
		}
	} else {
		id, restored, err := signerIdentity(dir, r)
		if err != nil {
			return err
		}
		id.Close()
		pin = restored
	}
	fp, err := psbtpq.PairFingerprint(pin)
	if err != nil {
		return err
	}
	if _, err := fmt.Fprintln(screen, fp); err != nil {
		return err
	}
	return json.NewEncoder(out).Encode(pin)
}

func pair(dir, expected string, r io.Reader) error {
	raw, err := io.ReadAll(io.LimitReader(r, 8193))
	if err != nil || len(raw) > 8192 {
		return errProcess
	}
	var pin psbtpq.DevicePin
	if json.Unmarshal(raw, &pin) != nil {
		return errProcess
	}
	canonical, err := json.Marshal(pin)
	if err != nil || !bytes.Equal(bytes.TrimSpace(raw), canonical) {
		return errProcess
	}
	return psbtpq.PairStore(dir).Enroll(pin, expected)
}
