package main

import (
	"context"
	"errors"
	"io"
)

// runLive comes next in P8 (T3).
func runLive(ctx context.Context, args []string, stderr io.Writer) error {
	return errors.New("live mode is not built yet")
}
