// Command featurize turns a raw dataset into a feature CSV for training.
//
// It is the offline half of D6: cmd/tailer uses the same internal/features
// package online, so training and serving compute features the same way.
//
//	featurize csic [-in data/raw/csic2010] [-out data/processed]
//	featurize srbh [-in data/raw/srbh2020/data_capec_multilabel.csv] [-out data/processed]
//	featurize modsec [-in data/raw/modsec-30day/owasp.zip] [-out data/processed]
//	featurize traefik -run <id> [-lab data/lab] [-out data/processed]
//
// Each run writes <out>/<source>.features.csv.gz (lab runs: lab-<id>.features.csv.gz)
// and <out>/features.json.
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
	"github.com/ivanwe2/underattack/internal/parse/modsec"
	"github.com/ivanwe2/underattack/internal/parse/srbh"
	"github.com/ivanwe2/underattack/internal/schema"
)

const usage = `Usage: featurize <source> [-in path] [-out dir]

Sources:
  csic      CSIC 2010: a directory with the three raw request files
  srbh      SR-BH 2020: data_capec_multilabel.csv
  modsec    ModSecurity 30-day 2025: owasp.zip, read without unpacking (attacks only)
  traefik   a captured lab run: data/lab/<run>/traefik.log, labelled by its sources.csv (P5)

Writes <out>/<source>.features.csv.gz and <out>/features.json.
Run "featurize <source> -h" for the defaults.
`

// errUsage marks errors caused by wrong command-line usage. main exits with
// status 2 for them, the Unix convention for "you called me wrong".
var errUsage = errors.New("usage error")

// input is one file to read and the parser that reads it.
type input struct {
	path   string // the file, or a name for error messages when open is set
	parser parse.Parser
	open   func() (io.ReadCloser, error) // nil: os.Open(path)
}

// sources maps a source name to its default -in path and to the files it reads.
var sources = map[string]struct {
	defaultIn string
	inputs    func(in string) ([]input, error)
}{
	"csic":   {filepath.Join("data", "raw", "csic2010"), csicInputs},
	"srbh":   {filepath.Join("data", "raw", "srbh2020", "data_capec_multilabel.csv"), srbhInputs},
	"modsec": {filepath.Join("data", "raw", "modsec-30day", "owasp.zip"), modsecInputs},
}

// csicInputs lists the three CSIC files. CSIC labels by file, so each file gets
// its own parser carrying the label and source (P2 plan, section 5.1).
func csicInputs(dir string) ([]input, error) {
	return []input{
		{path: filepath.Join(dir, "normalTrafficTraining.txt"), parser: csic.Parser{Label: schema.LabelBenign, Source: "csic-train-normal"}},
		{path: filepath.Join(dir, "normalTrafficTest.txt"), parser: csic.Parser{Label: schema.LabelBenign, Source: "csic-test-normal"}},
		{path: filepath.Join(dir, "anomalousTrafficTest.txt"), parser: csic.Parser{Label: schema.LabelAttack, Source: "csic-test-anomalous"}},
	}, nil
}

func srbhInputs(file string) ([]input, error) {
	return []input{{path: file, parser: srbh.Parser{}}}, nil
}

// modsecInputs lists the 30 daily logs inside the ModSecurity archive, oldest
// first. Each is read straight from the zip file, and its requests get the
// source "modsec-<date>".
func modsecInputs(zipPath string) ([]input, error) {
	days, err := modsec.Days(zipPath)
	if err != nil {
		return nil, err
	}
	inputs := make([]input, 0, len(days))
	for _, d := range days {
		inputs = append(inputs, input{
			path:   zipPath + ":" + d.Name,
			parser: modsec.Parser{Source: "modsec-" + d.Date.Format("2006-01-02")},
			open:   d.Open,
		})
	}
	return inputs, nil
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
	case "csic", "srbh", "modsec":
		return runSource(name, args[1:], stdout, stderr)
	case "traefik":
		return runLab(args[1:], stdout, stderr)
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
	inputs, err := src.inputs(*in)
	if err != nil {
		return err
	}
	st, err := writeFeatures(path, inputs)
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
