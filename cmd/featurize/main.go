// Command featurize turns a raw dataset into a feature CSV for training.
//
// It is the offline half of D6: cmd/tailer uses the same internal/features
// package online, so training and serving compute features the same way.
//
//	featurize csic [-in data/raw/csic2010] [-out data/processed]
//	featurize srbh [-in data/raw/srbh2020/data_capec_multilabel.csv] [-out data/processed]
//
// Each run writes <out>/<source>.features.csv.gz and <out>/features.json.
// Run it from the repository root, where the default paths point.
package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/ivanwe2/underattack/internal/parse"
	"github.com/ivanwe2/underattack/internal/parse/csic"
	"github.com/ivanwe2/underattack/internal/parse/srbh"
	"github.com/ivanwe2/underattack/internal/schema"
)

const usage = `Usage: featurize <source> [-in path] [-out dir]

Sources:
  csic      CSIC 2010: a directory with the three raw request files
  srbh      SR-BH 2020: data_capec_multilabel.csv
  traefik   Traefik JSON access log (P5, not implemented yet)

Writes <out>/<source>.features.csv.gz and <out>/features.json.
Run "featurize <source> -h" for the defaults.
`

// errUsage marks errors caused by wrong command-line usage. main exits with
// status 2 for them, the Unix convention for "you called me wrong".
var errUsage = errors.New("usage error")

// input is one file to read and the parser that reads it.
type input struct {
	path   string
	parser parse.Parser
}

// sources maps a source name to its default -in path and to the files it reads.
var sources = map[string]struct {
	defaultIn string
	inputs    func(in string) []input
}{
	"csic": {filepath.Join("data", "raw", "csic2010"), csicInputs},
	"srbh": {filepath.Join("data", "raw", "srbh2020", "data_capec_multilabel.csv"), srbhInputs},
}

// csicInputs lists the three CSIC files. CSIC labels by file, so each file gets
// its own parser carrying the label and source (P2 plan, section 5.1).
func csicInputs(dir string) []input {
	return []input{
		{filepath.Join(dir, "normalTrafficTraining.txt"), csic.Parser{Label: schema.LabelBenign, Source: "csic-train-normal"}},
		{filepath.Join(dir, "normalTrafficTest.txt"), csic.Parser{Label: schema.LabelBenign, Source: "csic-test-normal"}},
		{filepath.Join(dir, "anomalousTrafficTest.txt"), csic.Parser{Label: schema.LabelAttack, Source: "csic-test-anomalous"}},
	}
}

func srbhInputs(file string) []input {
	return []input{{file, srbh.Parser{}}}
}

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
	switch name := args[0]; name {
	case "-h", "-help", "--help", "help":
		fmt.Fprint(stdout, usage)
		return nil
	case "csic", "srbh":
		return runSource(name, args[1:], stdout, stderr)
	case "traefik":
		return errors.New(`source "traefik" is not implemented yet: lab logs come in P5`)
	default:
		fmt.Fprint(stderr, usage)
		return fmt.Errorf("%w: unknown source %q", errUsage, name)
	}
}

// runSource parses the flags of one source, writes its feature file and
// features.json, and prints a one-line summary.
func runSource(name string, args []string, stdout, stderr io.Writer) error {
	src := sources[name]
	fs := flag.NewFlagSet("featurize "+name, flag.ContinueOnError)
	fs.SetOutput(stderr)
	in := fs.String("in", src.defaultIn, "input file or directory")
	out := fs.String("out", filepath.Join("data", "processed"), "output directory")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil // -h: the flag package already printed the defaults
		}
		return fmt.Errorf("%w: %v", errUsage, err)
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("%w: unexpected argument %q", errUsage, fs.Arg(0))
	}

	if err := os.MkdirAll(*out, 0o755); err != nil {
		return err
	}
	start := time.Now()
	path := filepath.Join(*out, name+".features.csv.gz")
	st, err := writeFeatures(path, src.inputs(*in))
	if err != nil {
		return err
	}
	if err := writeSchema(filepath.Join(*out, "features.json")); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "%s: %d requests (%d benign, %d attack; %d with a body) -> %s in %v\n",
		name, st.rows, st.benign, st.attack, st.withBody, path, time.Since(start).Round(time.Millisecond))
	return nil
}
