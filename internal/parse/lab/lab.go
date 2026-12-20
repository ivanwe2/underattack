// Package lab labels the requests of a captured lab run (P5) by their traffic source: the pod whose IP sent the
// request while that pod ran (D10: labels come from the source, never from the payload). featurize and the tailer's
// replay (P8) both label runs with it, so a run gets the same labels in training and in the window results.
package lab

import (
	"encoding/csv"
	"fmt"
	"io"
	"iter"
	"os"
	"slices"
	"time"

	"github.com/ivanwe2/underattack/internal/parse/traefik"
	"github.com/ivanwe2/underattack/internal/schema"
)

// Host is the lab target's Host header (D36): a run keeps only its requests.
const Host = "juice-shop.homelab.internal"

// slack widens each source's time span, as scripts/lab-capture.py does for its completeness check: a pod's
// container start and end times have whole seconds.
const slack = 5 * time.Second

// Labels says what each lab traffic source sends.
var Labels = map[string]schema.Label{
	"trafficgen":  schema.LabelBenign,
	"tools-check": schema.LabelBenign, // the smoke run's harmless version requests
	"sqlmap":      schema.LabelAttack,
	"nikto":       schema.LabelAttack,
	"ffuf":        schema.LabelAttack,
	"hydra":       schema.LabelAttack,
	"xss-replay":  schema.LabelAttack,
}

// Source is one row of a run's sources.csv, written by scripts/lab-capture.py.
type Source struct {
	Pod, IP, Name string
	Start, End    time.Time
}

// Parser labels the requests of a Traefik capture by their source. Requests from no source (a browser on the LAN,
// or before or after every source) are dropped and counted in Dropped.
type Parser struct {
	Run     string
	Sources []Source
	Inner   traefik.Parser
	Dropped int
}

// New returns a parser for run that keeps only the lab target's requests.
func New(run string, sources []Source) *Parser {
	return &Parser{Run: run, Sources: sources, Inner: traefik.Parser{Host: Host}}
}

// Parse yields the labelled requests. Source becomes "lab-<run>-<source>"; attacks also get AttackType <source>.
func (p *Parser) Parse(r io.Reader) iter.Seq2[schema.Request, error] {
	return func(yield func(schema.Request, error) bool) {
		for req, err := range p.Inner.Parse(r) {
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
				p.Dropped++
				continue
			}
			req.Label = Labels[src.Name]
			req.Source = "lab-" + p.Run + "-" + src.Name // run and source: never features
			if req.Label == schema.LabelAttack {
				req.AttackType = src.Name
			}
			if !yield(req, nil) {
				return
			}
		}
	}
}

// match finds the request's source. Two matches would mean two pods with one IP at the same time, which
// labels can't resolve, so it is an error rather than a guess.
func (p *Parser) match(req schema.Request) (*Source, error) {
	var found *Source
	for i := range p.Sources {
		s := &p.Sources[i]
		if req.Client != s.IP || req.Time.Before(s.Start.Add(-slack)) || req.Time.After(s.End.Add(slack)) {
			continue
		}
		if found != nil {
			return nil, fmt.Errorf("request at %s from %s matches two sources: %s and %s",
				req.Time.Format(time.RFC3339Nano), req.Client, found.Pod, s.Pod)
		}
		found = s
	}
	return found, nil
}

// ReadSources reads sources.csv: pod, ip, source, start, end.
func ReadSources(path string) ([]Source, error) {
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
	var out []Source
	for i, row := range rows[1:] {
		s := Source{Pod: row[0], IP: row[1], Name: row[2]}
		if _, ok := Labels[s.Name]; !ok {
			return nil, fmt.Errorf("%s: row %d: unknown source %q", path, i+2, s.Name)
		}
		if s.IP == "" {
			return nil, fmt.Errorf("%s: row %d: no IP for %s", path, i+2, s.Pod)
		}
		if s.Start, err = time.Parse(time.RFC3339, row[3]); err != nil {
			return nil, fmt.Errorf("%s: row %d: start: %w", path, i+2, err)
		}
		if s.End, err = time.Parse(time.RFC3339, row[4]); err != nil {
			return nil, fmt.Errorf("%s: row %d: end: %w", path, i+2, err)
		}
		out = append(out, s)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("%s: no sources", path)
	}
	return out, nil
}
