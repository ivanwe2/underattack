package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/ivanwe2/underattack/internal/parse/lab"
)

// runLab featurizes one captured lab run (P5): data/lab/<run>/traefik.log, labelled by
// data/lab/<run>/sources.csv, into <out>/lab-<run>.features.csv.gz and <out>/features.json.
func runLab(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("featurize traefik", flag.ContinueOnError)
	fs.SetOutput(stderr)
	runID := fs.String("run", "", "run id, e.g. a1 (required)")
	labDir := fs.String("lab", filepath.Join("data", "lab"), "folder with the captured runs")
	out := fs.String("out", filepath.Join("data", "processed"), "output directory")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return fmt.Errorf("%w: %v", errUsage, err)
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("%w: unexpected argument %q", errUsage, fs.Arg(0))
	}
	if *runID == "" {
		return fmt.Errorf("%w: -run is required", errUsage)
	}

	dir := filepath.Join(*labDir, *runID)
	srcs, err := lab.ReadSources(filepath.Join(dir, "sources.csv"))
	if err != nil {
		return err
	}
	if err := os.MkdirAll(*out, 0o755); err != nil {
		return err
	}
	start := time.Now()
	lp := lab.New(*runID, srcs)
	path := filepath.Join(*out, "lab-"+*runID+".features.csv.gz")
	st, err := writeFeatures(path, []input{{path: filepath.Join(dir, "traefik.log"), parser: lp}})
	if err != nil {
		return err
	}
	if st.rows == 0 {
		os.Remove(path)
		return fmt.Errorf("run %s: no request matched a source (%d dropped)", *runID, lp.Dropped)
	}
	if err := writeSchema(filepath.Join(*out, "features.json")); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "traefik run %s: %d requests (%d benign, %d attack; %d with a body), %d dropped (no source) -> %s in %v\n",
		*runID, st.rows, st.benign, st.attack, st.withBody, lp.Dropped, path, time.Since(start).Round(time.Millisecond))
	return nil
}
