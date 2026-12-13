// Command featurize turns a raw dataset or an access log into a feature CSV.
//
// It is the offline half of D6: cmd/tailer uses the same internal/features
// package online, so training and serving compute features the same way.
// The sources are implemented in P2; until then this program only prints usage.
package main

import (
	"errors"
	"fmt"
	"io"
	"os"
)

const usage = `Usage: featurize <source> [flags]

Sources (implemented in P2):
  csic      CSIC 2010 raw HTTP request files
  srbh      SR-BH 2020 CSV
  traefik   Traefik JSON access log

Writes data/processed/<source>.features.csv.gz and features.json.
`

// errUsage marks errors caused by wrong command-line usage. main exits with
// status 2 for them, the Unix convention for "you called me wrong".
var errUsage = errors.New("usage error")

func main() {
	if err := run(os.Args[1:], os.Stdout, os.Stderr); err != nil {
		fmt.Fprintln(os.Stderr, "featurize:", err)
		if errors.Is(err, errUsage) {
			os.Exit(2)
		}
		os.Exit(1)
	}
}

// run holds the program's logic. The arguments and output streams are
// parameters, so a test can call run directly instead of starting a process
// and capturing what it prints.
func run(args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return fmt.Errorf("%w: no source given", errUsage)
	}
	switch args[0] {
	case "-h", "-help", "--help", "help":
		fmt.Fprint(stdout, usage)
		return nil
	case "csic", "srbh", "traefik":
		return fmt.Errorf("source %q is not implemented yet (P2)", args[0])
	default:
		fmt.Fprint(stderr, usage)
		return fmt.Errorf("%w: unknown source %q", errUsage, args[0])
	}
}
