// Package traefik parses Traefik's JSON access log (accesslog.format=json): one
// JSON object per line. Field names are from the Traefik v3.8 documentation.
//
// This is a stub for P2. Before the lab relies on it (P4/P5), check against a
// real log line: whether RequestPath keeps the percent-encoding exactly as the
// client sent it, and the exact StartUTC format. The query must stay in the log
// (accesslog.fields.queryParameters.defaultMode=keep, Traefik's default), or the
// detector is blind to query attacks.
package traefik

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"iter"
	"strings"
	"time"

	"github.com/ivanwe2/underattack/internal/parse"
	"github.com/ivanwe2/underattack/internal/schema"
)

// Source is the Source of every request read from Traefik's log.
const Source = "traefik"

// entry holds the access-log fields we read; Traefik writes about 40 more,
// which json.Unmarshal ignores. Headers are dropped by Traefik by default, and
// we never read them anyway (D8).
type entry struct {
	StartUTC           time.Time `json:"StartUTC"`           // when processing started
	ClientHost         string    `json:"ClientHost"`         // client IP
	RequestMethod      string    `json:"RequestMethod"`      // "GET", "POST", ...
	RequestPath        string    `json:"RequestPath"`        // "the HTTP request URI, not including the scheme, host or port"
	DownstreamStatus   int       `json:"DownstreamStatus"`   // status sent to the client
	RequestContentSize int64     `json:"RequestContentSize"` // request body bytes
}

// Parser parses a Traefik JSON access log. The zero value is ready to use.
type Parser struct{}

var _ parse.Parser = Parser{}

// Parse yields one request per log line. Lab traffic has no label in the log:
// Label stays unknown, and P5 labels it from the traffic source (D10).
func (Parser) Parse(r io.Reader) iter.Seq2[schema.Request, error] {
	return func(yield func(schema.Request, error) bool) {
		sc := bufio.NewScanner(r)
		sc.Buffer(make([]byte, 0, 64*1024), 1<<20) // lines up to 1 MB
		n := 0
		for sc.Scan() {
			n++
			if len(sc.Bytes()) == 0 {
				continue
			}
			var e entry
			if err := json.Unmarshal(sc.Bytes(), &e); err != nil {
				yield(schema.Request{}, fmt.Errorf("line %d: %w", n, err))
				return
			}
			if e.RequestMethod == "" || e.RequestPath == "" {
				yield(schema.Request{}, fmt.Errorf("line %d: %w", n, errNotAccessLog))
				return
			}
			req := schema.Request{
				Time:    e.StartUTC,
				Client:  e.ClientHost,
				Method:  e.RequestMethod,
				Status:  e.DownstreamStatus,
				HasBody: e.RequestContentSize > 0,
				Source:  Source,
			}
			req.Path, req.Query, _ = strings.Cut(e.RequestPath, "?")
			if !yield(req, nil) {
				return
			}
		}
		if err := sc.Err(); err != nil {
			yield(schema.Request{}, fmt.Errorf("line %d: %w", n+1, err))
		}
	}
}

var errNotAccessLog = errors.New("not an access log entry: RequestMethod or RequestPath is missing")
