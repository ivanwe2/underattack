// Package csic parses the CSIC 2010 HTTP dataset: raw HTTP requests, one after
// another, separated by blank lines. Only the method, path and query of the
// request line are kept; bodies are skipped but noted in HasBody (D7, D25).
package csic

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"iter"
	"strconv"
	"strings"

	"github.com/ivanwe2/underattack/internal/parse"
	"github.com/ivanwe2/underattack/internal/schema"
)

// Parser parses one CSIC file. The dataset keeps normal and anomalous requests
// in separate files, so the label comes from the file, not from the text.
type Parser struct {
	Label  schema.Label // the label of every request in the file
	Source string       // e.g. "csic-test-anomalous"
}

// The compiler checks that Parser satisfies parse.Parser.
var _ parse.Parser = Parser{}

// requestLine parses "METHOD target PROTOCOL" into a request carrying the
// parser's label and source.
func (p Parser) requestLine(line string) (schema.Request, error) {
	fields := strings.Fields(line)
	if len(fields) != 3 || !strings.HasPrefix(fields[2], "HTTP/") {
		return schema.Request{}, fmt.Errorf("expected a request line (method, target, protocol), got %q", line)
	}
	path, query := splitTarget(fields[1])
	return schema.Request{
		Method: fields[0],
		Path:   path,
		Query:  query,
		Label:  p.Label,
		Source: p.Source,
	}, nil
}

// Parse yields the requests in r, in order.
func (p Parser) Parse(r io.Reader) iter.Seq2[schema.Request, error] {
	return func(yield func(schema.Request, error) bool) {
		sc := bufio.NewScanner(r)
		sc.Buffer(make([]byte, 0, 64*1024), 1<<20) // lines up to 1 MB
		n := 0                                     // current line number, for error messages

		// next reads one line, without its line ending (LF or CRLF).
		next := func() (string, bool) {
			if !sc.Scan() {
				return "", false
			}
			n++
			return strings.TrimSuffix(sc.Text(), "\r"), true
		}
		// fail yields an error that names the current line.
		fail := func(err error) {
			yield(schema.Request{}, fmt.Errorf("line %d: %w", n, err))
		}

		for {
			line, ok := next()
			if !ok {
				break // the input ended between two requests: done
			}
			if line == "" {
				continue // blank lines separate requests
			}
			req, err := p.requestLine(line)
			if err != nil {
				fail(err)
				return
			}

			// Headers, up to the first blank line. Only Content-Length matters.
			bodyLen := 0
			for {
				header, ok := next()
				if !ok {
					fail(errors.New("input ends inside the headers"))
					return
				}
				if header == "" {
					break
				}
				name, value, _ := strings.Cut(header, ":")
				if strings.EqualFold(name, "Content-Length") {
					bodyLen, err = strconv.Atoi(strings.TrimSpace(value))
					if err != nil {
						fail(fmt.Errorf("bad Content-Length: %w", err))
						return
					}
				}
			}

			// A body is one line in CSIC. It is read past, never stored (D7).
			if bodyLen > 0 {
				if _, ok := next(); !ok {
					fail(errors.New("input ends before the body"))
					return
				}
				req.HasBody = true
			}

			if !yield(req, nil) {
				return // the caller stopped early
			}
		}
		if err := sc.Err(); err != nil {
			fail(err)
		}
	}
}

// splitTarget turns a request-line target into its raw path and query.
// CSIC writes absolute URLs (http://localhost:8080/tienda1/index.jsp?id=2), so
// the scheme and host are dropped. A bare path (/a?b=1) is used as it is.
func splitTarget(target string) (path, query string) {
	for _, scheme := range []string{"http://", "https://"} {
		rest, ok := strings.CutPrefix(target, scheme)
		if !ok {
			continue
		}
		// The host ends at the first '/' or '?'.
		i := strings.IndexAny(rest, "/?")
		switch {
		case i < 0: // only a host: the path is the root
			target = "/"
		case rest[i] == '?': // a host, then straight to the query
			target = "/" + rest[i:]
		default:
			target = rest[i:]
		}
		break
	}
	path, query, _ = strings.Cut(target, "?")
	return path, query
}
