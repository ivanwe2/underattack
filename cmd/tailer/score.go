package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/ivanwe2/underattack/internal/features"
	"github.com/ivanwe2/underattack/internal/parse/lab"
	"github.com/ivanwe2/underattack/internal/schema"
	"github.com/ivanwe2/underattack/internal/window"
)

// runScore is the first half of replay: a captured lab run, through the parser, the features and the model
// service, into one CSV row per request. Scoring is the slow part, so it happens once per run and model.
func runScore(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("tailer score", flag.ContinueOnError)
	fs.SetOutput(stderr)
	runID := fs.String("run", "", "lab run id, e.g. g1 (required)")
	labDir := fs.String("lab", filepath.Join("data", "lab"), "folder with the captured runs")
	svcURL := fs.String("service", "http://localhost:8000", "model service URL")
	out := fs.String("out", "", "output CSV (default data/processed/lab-<run>.<model>.events.csv)")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	if *runID == "" {
		return fmt.Errorf("%w: -run is required", errUsage)
	}

	dir := filepath.Join(*labDir, *runID)
	srcs, err := lab.ReadSources(filepath.Join(dir, "sources.csv"))
	if err != nil {
		return err
	}
	svc, err := newService(ctx, *svcURL)
	if err != nil {
		return err
	}
	f, err := os.Open(filepath.Join(dir, "traefik.log"))
	if err != nil {
		return err
	}
	defer f.Close()

	p := lab.New(*runID, srcs)
	var reqs []schema.Request
	var rows [][]float64
	for req, err := range p.Parse(f) {
		if err != nil {
			return fmt.Errorf("run %s: %w", *runID, err)
		}
		reqs = append(reqs, req)
		rows = append(rows, features.Extract(req.Method, req.Path, req.Query))
	}
	if len(reqs) == 0 {
		return fmt.Errorf("run %s: no request matched a source (%d dropped)", *runID, p.Dropped)
	}
	scores, err := svc.predict(ctx, rows)
	if err != nil {
		return err
	}

	prefix := "lab-" + *runID + "-"
	evs := make([]scored, len(reqs))
	var attacks, flagged, failed int
	for i, r := range reqs {
		evs[i] = scored{
			Event: window.Event{
				Time:        r.Time,
				Flagged:     scores[i] > svc.threshold,
				FailedLogin: failedLogin(r),
				Attack:      r.Label == schema.LabelAttack,
			},
			Source:  strings.TrimPrefix(r.Source, prefix),
			PAttack: scores[i],
		}
		attacks += btoi(evs[i].Attack)
		flagged += btoi(evs[i].Flagged)
		failed += btoi(evs[i].FailedLogin)
	}
	slices.SortStableFunc(evs, func(a, b scored) int { return a.Time.Compare(b.Time) })

	if *out == "" {
		*out = filepath.Join("data", "processed", "lab-"+*runID+"."+svc.model+".events.csv")
	}
	if err := writeEvents(*out, evs); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "run %s with %s (threshold %.6g): %d requests, %d attacks, %d flagged, %d failed logins, %d dropped -> %s\n",
		*runID, svc.model, svc.threshold, len(evs), attacks, flagged, failed, p.Dropped, *out)
	return nil
}

func btoi(b bool) int {
	if b {
		return 1
	}
	return 0
}

// parseFlags parses a subcommand's flags; -h prints them and isn't an error.
func parseFlags(fs *flag.FlagSet, args []string) error {
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return errHelp
		}
		return fmt.Errorf("%w: %v", errUsage, err)
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("%w: unexpected argument %q", errUsage, fs.Arg(0))
	}
	return nil
}

// errHelp ends a subcommand after -h without an error message; run turns it into nil.
var errHelp = errors.New("help shown")
