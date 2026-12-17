package main

import (
	"encoding/csv"
	"errors"
	"flag"
	"fmt"
	"io"
	"iter"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/ivanwe2/underattack/internal/parse/traefik"
	"github.com/ivanwe2/underattack/internal/schema"
)

// labHost is the lab target's Host header (D36): the capture keeps only its requests.
const labHost = "juice-shop.homelab.internal"

// labSlack widens each source's time span, as scripts/lab-capture.py does for its completeness check: a pod's
// container start and end times have whole seconds.
const labSlack = 5 * time.Second

// labLabels says what each lab traffic source sends (D10: labels come from the source, never from the payload).
var labLabels = map[string]schema.Label{
	"trafficgen":  schema.LabelBenign,
	"tools-check": schema.LabelBenign, // the smoke run's harmless version requests
	"sqlmap":      schema.LabelAttack,
	"nikto":       schema.LabelAttack,
	"ffuf":        schema.LabelAttack,
	"hydra":       schema.LabelAttack,
	"xss-replay":  schema.LabelAttack,
}

// labSource is one row of a run's sources.csv, written by scripts/lab-capture.py.
type labSource struct {
	pod, ip, source string
	start, end      time.Time
}

// labParser labels the requests of a Traefik capture by their source: the pod whose IP is the request's
// ClientHost and whose time span holds the request. Requests from no source (a browser on the LAN, or before
// or after every source) are dropped and counted.
type labParser struct {
	run     string
	sources []labSource
	inner   traefik.Parser
	dropped int
}

func (p *labParser) Parse(r io.Reader) iter.Seq2[schema.Request, error] {
	return func(yield func(schema.Request, error) bool) {
		for req, err := range p.inner.Parse(r) {
			if err != nil {
				yield(req, err)
				return
			}
			src, err := p.match(req)
			if err != nil {
				yield(schema.Request{}, err)
				return
			}
			if src == nil {
				p.dropped++
				continue
			}
			req.Label = labLabels[src.source]
			req.Source = "lab-" + p.run + "-" + src.source // run and source: never features
			if req.Label == schema.LabelAttack {
				req.AttackType = src.source
			}
			if !yield(req, nil) {
				return
			}
		}
	}
}

// match finds the request's source. Two matches would mean two pods with one IP at the same time, which
// labels can't resolve, so it is an error rather than a guess.
func (p *labParser) match(req schema.Request) (*labSource, error) {
	var found *labSource
	for i := range p.sources {
		s := &p.sources[i]
		if req.Client != s.ip || req.Time.Before(s.start.Add(-labSlack)) || req.Time.After(s.end.Add(labSlack)) {
			continue
		}
		if found != nil {
			return nil, fmt.Errorf("request at %s from %s matches two sources: %s and %s",
				req.Time.Format(time.RFC3339Nano), req.Client, found.pod, s.pod)
		}
		found = s
	}
	return found, nil
}

// readSources reads sources.csv: pod, ip, source, start, end.
func readSources(path string) ([]labSource, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	rows, err := csv.NewReader(f).ReadAll()
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	want := []string{"pod", "ip", "source", "start", "end"}
	if len(rows) == 0 || !slices.Equal(rows[0], want) {
		return nil, fmt.Errorf("%s: header must be %v", path, want)
	}
	var out []labSource
	for i, row := range rows[1:] {
		s := labSource{pod: row[0], ip: row[1], source: row[2]}
		if _, ok := labLabels[s.source]; !ok {
			return nil, fmt.Errorf("%s: row %d: unknown source %q", path, i+2, s.source)
		}
		if s.ip == "" {
			return nil, fmt.Errorf("%s: row %d: no IP for %s", path, i+2, s.pod)
		}
		if s.start, err = time.Parse(time.RFC3339, row[3]); err != nil {
			return nil, fmt.Errorf("%s: row %d: start: %w", path, i+2, err)
		}
		if s.end, err = time.Parse(time.RFC3339, row[4]); err != nil {
			return nil, fmt.Errorf("%s: row %d: end: %w", path, i+2, err)
		}
		out = append(out, s)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("%s: no sources", path)
	}
	return out, nil
}

// runLab featurizes one captured lab run (P5): data/lab/<run>/traefik.log, labelled by
// data/lab/<run>/sources.csv, into <out>/lab-<run>.features.csv.gz and <out>/features.json.
func runLab(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("featurize traefik", flag.ContinueOnError)
	fs.SetOutput(stderr)
	runID := fs.String("run", "", "run id, e.g. a1 (required)")
	lab := fs.String("lab", filepath.Join("data", "lab"), "folder with the captured runs")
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

	dir := filepath.Join(*lab, *runID)
	srcs, err := readSources(filepath.Join(dir, "sources.csv"))
	if err != nil {
		return err
	}
	if err := os.MkdirAll(*out, 0o755); err != nil {
		return err
	}
	start := time.Now()
	lp := &labParser{run: *runID, sources: srcs, inner: traefik.Parser{Host: labHost}}
	path := filepath.Join(*out, "lab-"+*runID+".features.csv.gz")
	st, err := writeFeatures(path, []input{{path: filepath.Join(dir, "traefik.log"), parser: lp}})
	if err != nil {
		return err
	}
	if st.rows == 0 {
		os.Remove(path)
		return fmt.Errorf("run %s: no request matched a source (%d dropped)", *runID, lp.dropped)
	}
	if err := writeSchema(filepath.Join(*out, "features.json")); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "traefik run %s: %d requests (%d benign, %d attack; %d with a body), %d dropped (no source) -> %s in %v\n",
		*runID, st.rows, st.benign, st.attack, st.withBody, lp.dropped, path, time.Since(start).Round(time.Millisecond))
	return nil
}
