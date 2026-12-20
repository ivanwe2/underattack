// Command tailer is the detector's second layer (P8): access-log lines -> 37 features (Go, D6) -> the model service
// (P7) -> ten-second buckets -> P(under attack) for the last minute and the last five minutes (internal/window, D51).
//
//	tailer score   -run <id> [-lab data/lab] [-service URL] [-out file]
//	    a captured lab run -> one row per request: time, source, label, score, flagged, failed login (CSV)
//	tailer windows -events <file> [-models file] -out <file> [-benign-only] [-overlay <file> -tool <name> -stretch k -start d]
//	    scored requests -> one row every 10 seconds: the counts of both windows, and P if -models is given (CSV)
//	tailer live    -models <file> [-service URL] [-listen :9090] [-namespace kube-system] [-traefik-service traefik-lab]
//	    Traefik's pods -> Prometheus metrics
//
// Replay (score, then windows) and live share everything after reading a line: the parser, the features, the model
// service and internal/window. Written by Claude and reviewed by Ivan (D54); internal/window is Ivan's.
package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"
)

const usage = `usage:
  tailer score   -run <id> [-lab data/lab] [-service URL] [-out file]
  tailer windows -events <file> -out <file> [-models file] [-benign-only] [-overlay <file> -tool <name> [-stretch k] [-start d]]
  tailer live    -models <file> [-service URL] [-listen :9090] [-namespace kube-system] [-traefik-service traefik-lab]
Run a subcommand with -h for its flags.
`

// errUsage marks errors in the command line: exit code 2, as the flag package does.
var errUsage = errors.New("usage")

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, os.Args[1:], os.Stdout, os.Stderr); err != nil {
		fmt.Fprintln(os.Stderr, "tailer:", err)
		if errors.Is(err, errUsage) {
			os.Exit(2)
		}
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return fmt.Errorf("%w: a subcommand is required", errUsage)
	}
	switch args[0] {
	case "-h", "-help", "--help", "help":
		fmt.Fprint(stdout, usage)
		return nil
	}
	var err error
	switch args[0] {
	case "score":
		err = runScore(ctx, args[1:], stdout, stderr)
	case "windows":
		err = runWindows(args[1:], stdout, stderr)
	case "live":
		err = runLive(ctx, args[1:], stderr)
	default:
		fmt.Fprint(stderr, usage)
		return fmt.Errorf("%w: unknown subcommand %q", errUsage, args[0])
	}
	if errors.Is(err, errHelp) {
		return nil
	}
	return err
}
