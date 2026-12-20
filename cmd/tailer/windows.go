package main

import (
	"encoding/csv"
	"flag"
	"fmt"
	"io"
	"os"
	"slices"
	"strconv"
	"time"

	"github.com/ivanwe2/underattack/internal/window"
)

// runWindows is the second half of replay: scored requests into one row every Step, with the counts of both windows
// and, given window models, their P. With -overlay it lays a recorded attack, slowed down, over other traffic (D51):
// the same requests with their times stretched, which is how the five-minute model learns slow attacks.
func runWindows(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("tailer windows", flag.ContinueOnError)
	fs.SetOutput(stderr)
	events := fs.String("events", "", "scored requests, from tailer score (required)")
	out := fs.String("out", "", "output CSV (required)")
	modelsPath := fs.String("models", "", "window models (JSON); without them the P columns stay empty")
	benignOnly := fs.Bool("benign-only", false, "drop the attack requests of -events")
	overlay := fs.String("overlay", "", "scored requests to take one attack from")
	tool := fs.String("tool", "", "the attack to take from -overlay, e.g. sqlmap")
	stretch := fs.Float64("stretch", 1, "slow the overlaid attack down this many times")
	start := fs.Duration("start", 2*time.Minute, "when the overlaid attack begins, after the first request of -events")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	if *events == "" || *out == "" {
		return fmt.Errorf("%w: -events and -out are required", errUsage)
	}
	if (*overlay == "") != (*tool == "") {
		return fmt.Errorf("%w: -overlay and -tool go together", errUsage)
	}
	if *stretch < 1 {
		return fmt.Errorf("%w: -stretch must be at least 1", errUsage)
	}

	evs, err := readEvents(*events)
	if err != nil {
		return err
	}
	if *benignOnly {
		evs = slices.DeleteFunc(evs, func(e scored) bool { return e.Attack })
	}
	if len(evs) == 0 {
		return fmt.Errorf("%s: no requests", *events)
	}
	if *overlay != "" {
		ov, err := readEvents(*overlay)
		if err != nil {
			return err
		}
		if evs, err = addOverlay(evs, ov, *tool, *stretch, *start); err != nil {
			return fmt.Errorf("%s: %w", *overlay, err)
		}
	}
	var models *window.Models
	if *modelsPath != "" {
		m, err := window.Load(*modelsPath)
		if err != nil {
			return err
		}
		models = &m
	}

	rows := windowRows(evs, models)
	if err := writeWindows(*out, rows); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "%d requests -> %d windows -> %s\n", len(evs), len(rows), *out)
	return nil
}

// addOverlay lays tool's attack requests from ov over base (sorted by time): moved to begin start after base's first
// request, stretched k times, and cut at base's last request, where the recorded traffic ends.
func addOverlay(base, ov []scored, tool string, k float64, start time.Duration) ([]scored, error) {
	var attack []scored
	for _, e := range ov {
		if e.Attack && e.Source == tool {
			attack = append(attack, e)
		}
	}
	if len(attack) == 0 {
		return nil, fmt.Errorf("no attack requests from %q", tool)
	}
	first, last, t0 := base[0].Time, base[len(base)-1].Time, attack[0].Time
	out := slices.Clone(base)
	for _, e := range attack {
		e.Time = first.Add(start + time.Duration(float64(e.Time.Sub(t0))*k))
		if e.Time.After(last) {
			break // attack is sorted, so every later one is past the end too
		}
		out = append(out, e)
	}
	slices.SortStableFunc(out, func(a, b scored) int { return a.Time.Compare(b.Time) })
	return out, nil
}

// windowRow is one moment: the two windows that end there, and their P if window models were given.
type windowRow struct {
	End   time.Time
	One   window.Counts // the last minute
	Five  window.Counts // the last five minutes
	Score *window.Score // nil without models
}

// windowRows moves both windows through evs (sorted by time) in steps of window.Step, from the end of the first
// request's bucket to the end of the last one's. A window that reaches back before the first request is shorter, as
// after a restart of the live tailer.
func windowRows(evs []scored, m *window.Models) []windowRow {
	b := window.NewBuckets()
	for _, e := range evs {
		b.Add(e.Event)
	}
	// Truncate counts from the year 1, the buckets from 1970; the two are a whole number of Steps apart, so every
	// end falls on a bucket edge (a test checks it).
	first := evs[0].Time.Truncate(window.Step)
	last := evs[len(evs)-1].Time.Truncate(window.Step)
	var rows []windowRow
	for end := first.Add(window.Step); !end.After(last.Add(window.Step)); end = end.Add(window.Step) {
		r := windowRow{End: end, One: b.Sum(end, time.Minute), Five: b.Sum(end, 5*time.Minute)}
		if m != nil {
			s := m.Score(b, end)
			r.Score = &s
		}
		rows = append(rows, r)
	}
	return rows
}

// windowsHeader: the counts of both windows, their model inputs as Go computes them (window.FeatureNames, so the
// training never recomputes them, as D6), and P.
var windowsHeader = slices.Concat([]string{"end",
	"requests_1m", "flagged_1m", "failed_logins_1m", "attacks_1m",
	"requests_5m", "flagged_5m", "failed_logins_5m", "attacks_5m"},
	prefixed("1m_", window.FeatureNames), prefixed("5m_", window.FeatureNames),
	[]string{"p_1m", "p_5m", "p"})

func prefixed(prefix string, names []string) []string {
	out := make([]string, len(names))
	for i, n := range names {
		out[i] = prefix + n
	}
	return out
}

func writeWindows(path string, rows []windowRow) error {
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	w := csv.NewWriter(f)
	w.Write(windowsHeader)
	itoa := strconv.Itoa
	ftoa := func(x float64) string { return strconv.FormatFloat(x, 'g', -1, 64) }
	for _, r := range rows {
		rec := []string{r.End.UTC().Format(time.RFC3339),
			itoa(r.One.Requests), itoa(r.One.Flagged), itoa(r.One.FailedLogins), itoa(r.One.Attacks),
			itoa(r.Five.Requests), itoa(r.Five.Flagged), itoa(r.Five.FailedLogins), itoa(r.Five.Attacks)}
		for _, x := range slices.Concat(r.One.Features(), r.Five.Features()) {
			rec = append(rec, ftoa(x))
		}
		if r.Score != nil {
			rec = append(rec, ftoa(r.Score.OneMinute), ftoa(r.Score.FiveMinutes), ftoa(r.Score.P()))
		} else {
			rec = append(rec, "", "", "")
		}
		w.Write(rec)
	}
	w.Flush()
	if err := w.Error(); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}
