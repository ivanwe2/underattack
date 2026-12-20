// Package traefik parses Traefik's JSON access log (accesslog.format=json): one
// JSON object per line, as Traefik writes it or as the lab capture saves it with
// `kubectl logs --prefix --timestamps` (P5).
//
// Checked against the lab's Traefik 3.7 (P4, P5): RequestPath holds the path and
// the query exactly as the client sent them, percent-encoding kept; Traefik
// normalizes ".." segments before logging; StartUTC is RFC 3339 with nanoseconds.
// The query stays in the log because the field mode is keep (P4), or the
// detector would be blind to query attacks.
package traefik

import (
	"bufio"
	"bytes"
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
	RequestHost        string    `json:"RequestHost"`        // the Host header: which app was asked
	RequestMethod      string    `json:"RequestMethod"`      // "GET", "POST", ...
	RequestPath        string    `json:"RequestPath"`        // "the HTTP request URI, not including the scheme, host or port"
	DownstreamStatus   int       `json:"DownstreamStatus"`   // status sent to the client
	RequestContentSize int64     `json:"RequestContentSize"` // request body bytes
}

// Parser parses a Traefik JSON access log. The zero value keeps every request.
type Parser struct {
	// Host keeps only requests whose Host header (RequestHost) is Host; "" keeps all.
	Host string
}

var _ parse.Parser = Parser{}

// Parse yields one request per access-log line. It removes kubectl's prefix,
// and skips lines that aren't JSON (Traefik's own log, in text) and requests to
// other hosts. Lab traffic has no label in the log: Label stays unknown, and
// featurize labels it from the traffic source (D10).
func (p Parser) Parse(r io.Reader) iter.Seq2[schema.Request, error] {
	return func(yield func(schema.Request, error) bool) {
		sc := bufio.NewScanner(r)
		sc.Buffer(make([]byte, 0, 64*1024), 1<<20) // lines up to 1 MB
		n := 0
		for sc.Scan() {
			n++
			req, ok, err := p.ParseLine(sc.Bytes())
			if err != nil {
				yield(schema.Request{}, fmt.Errorf("line %d: %w", n, err))
				return
			}
			if !ok {
				continue
			}
			if !yield(req, nil) {
				return
			}
		}
		if err := sc.Err(); err != nil {
			yield(schema.Request{}, fmt.Errorf("line %d: %w", n+1, err))
		}
	}
}

// ParseLine parses one line, as Parse does. ok is false for a line to skip: empty, Traefik's own text log, or a
// request to another host. The live tailer (P8) reads its log streams line by line and calls this directly.
func (p Parser) ParseLine(line []byte) (req schema.Request, ok bool, err error) {
	line = stripKubectl(line)
	if len(line) == 0 || line[0] != '{' {
		return schema.Request{}, false, nil // empty, or Traefik's own text log
	}
	var e entry
	if err := json.Unmarshal(line, &e); err != nil {
		return schema.Request{}, false, err
	}
	if e.RequestMethod == "" || e.RequestPath == "" {
		return schema.Request{}, false, errNotAccessLog
	}
	if p.Host != "" && e.RequestHost != p.Host {
		return schema.Request{}, false, nil
	}
	req = schema.Request{
		Time:    e.StartUTC,
		Client:  e.ClientHost,
		Method:  e.RequestMethod,
		Status:  e.DownstreamStatus,
		HasBody: e.RequestContentSize > 0,
		Source:  Source,
	}
	req.Path, req.Query, _ = strings.Cut(e.RequestPath, "?")
	return req, true, nil
}

var errNotAccessLog = errors.New("not an access log entry: RequestMethod or RequestPath is missing")

// stripKubectl removes what `kubectl logs --prefix --timestamps` puts before a
// line: "[pod/<pod>/<container>] ", then "<RFC 3339 time> ". A plain line comes
// back as it is.
func stripKubectl(line []byte) []byte {
	if bytes.HasPrefix(line, []byte("[pod/")) {
		if _, rest, ok := bytes.Cut(line, []byte("] ")); ok {
			line = rest
		}
	}
	if ts, rest, ok := bytes.Cut(line, []byte(" ")); ok {
		if _, err := time.Parse(time.RFC3339Nano, string(ts)); err == nil {
			line = rest
		}
	}
	return line
}
