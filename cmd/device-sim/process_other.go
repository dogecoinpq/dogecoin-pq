//go:build !darwin && !linux

package main

import (
	"errors"
	"io"
)

func control(args []string, out, screen io.Writer) error {
	return errors.New("device-sim: process mode requires Linux or macOS")
}
