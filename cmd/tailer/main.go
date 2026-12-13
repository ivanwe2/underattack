// Command tailer is the live and replay detector: access logs -> features ->
// model service -> one-minute windows -> P(under attack) as Prometheus metrics.
//
// Built in P8 (live mode by Ivan, replay mode by Claude). This placeholder only
// keeps the package compiling until then.
package main

import (
	"fmt"
	"os"
)

func main() {
	fmt.Fprintln(os.Stderr, "tailer: not implemented yet (P8)")
	os.Exit(1)
}
