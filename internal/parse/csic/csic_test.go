package csic

import (
	"strings"
	"testing"

	"github.com/ivanwe2/underattack/internal/schema"
)

func TestSplitTarget(t *testing.T) {
	tests := []struct {
		name, target, wantPath, wantQuery string
	}{
		{"absolute URL with query", "http://localhost:8080/tienda1/publico/anadir.jsp?id=2&nombre=Vino+Rioja", "/tienda1/publico/anadir.jsp", "id=2&nombre=Vino+Rioja"},
		{"absolute URL without query", "http://localhost:8080/tienda1/index.jsp", "/tienda1/index.jsp", ""},
		{"https", "https://example.com/a/b?x=1", "/a/b", "x=1"},
		{"host only", "http://localhost:8080", "/", ""},
		{"host, then a query", "http://localhost:8080?x=1", "/", "x=1"},
		{"bare path", "/a?b=1", "/a", "b=1"},
		{"a second ? stays in the query", "/a?b=1?c", "/a", "b=1?c"},
		{"encoding stays raw", "/a%20b?q=%27or%271", "/a%20b", "q=%27or%271"},
		{"empty query", "/a?", "/a", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path, query := splitTarget(tt.target)
			if path != tt.wantPath || query != tt.wantQuery {
				t.Errorf("splitTarget(%q) = (%q, %q), want (%q, %q)",
					tt.target, path, query, tt.wantPath, tt.wantQuery)
			}
		})
	}
}

func TestRequestLine(t *testing.T) {
	p := Parser{Label: schema.LabelAttack, Source: "csic-test"}
	// req builds the request we expect: the parser's label and source are always copied in.
	req := func(method, path, query string) schema.Request {
		return schema.Request{Method: method, Path: path, Query: query, Label: schema.LabelAttack, Source: "csic-test"}
	}
	tests := []struct {
		name, line string
		want       schema.Request
		wantErr    bool
	}{
		{"absolute URL", "GET http://localhost:8080/tienda1/index.jsp?id=2 HTTP/1.1", req("GET", "/tienda1/index.jsp", "id=2"), false},
		{"bare path, no query", "POST /tienda1/miembros/editar.jsp HTTP/1.1", req("POST", "/tienda1/miembros/editar.jsp", ""), false},
		{"method kept as written", "get /a HTTP/1.0", req("get", "/a", ""), false},
		{"two fields", "GET /a", schema.Request{}, true},
		{"four fields", "GET /a b HTTP/1.1", schema.Request{}, true},
		{"no protocol", "GET /a b", schema.Request{}, true},
		{"a header, not a request line", "Host: localhost:8080", schema.Request{}, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := p.requestLine(tt.line)
			if (err != nil) != tt.wantErr {
				t.Fatalf("requestLine(%q) error = %v, want an error: %v", tt.line, err, tt.wantErr)
			}
			if got != tt.want {
				t.Errorf("requestLine(%q)\n got %+v\nwant %+v", tt.line, got, tt.want)
			}
		})
	}
}
func TestParse(t *testing.T) {
	const get = "GET http://localhost:8080/tienda1/publico/anadir.jsp?id=2&B1=A%F1adir HTTP/1.1\n" +
		"Host: localhost:8080\n" +
		"Connection: close\n" +
		"\n" +
		"\n"
	const post = "POST http://localhost:8080/tienda1/publico/anadir.jsp HTTP/1.1\n" +
		"Host: localhost:8080\n" +
		"Content-Length: 9\n" +
		"\n" +
		"id=2&x=%27\n" +
		"\n"
	p := Parser{Label: schema.LabelAttack, Source: "csic-test"}
	wantGet := schema.Request{Method: "GET", Path: "/tienda1/publico/anadir.jsp", Query: "id=2&B1=A%F1adir",
		Label: schema.LabelAttack, Source: "csic-test"}
	wantPost := schema.Request{Method: "POST", Path: "/tienda1/publico/anadir.jsp", HasBody: true,
		Label: schema.LabelAttack, Source: "csic-test"}

	tests := []struct {
		name    string
		input   string
		want    []schema.Request
		wantErr string // a substring of the error; "" means no error
	}{
		{"one GET", get, []schema.Request{wantGet}, ""},
		{"a POST with a body", post, []schema.Request{wantPost}, ""},
		{"two requests, extra blank lines", get + "\n\n" + post, []schema.Request{wantGet, wantPost}, ""},
		{"CRLF line endings", strings.ReplaceAll(get+post, "\n", "\r\n"), []schema.Request{wantGet, wantPost}, ""},
		{"empty input", "", nil, ""},
		{"two fields in the request line", "GET /a\n\n", nil, "line 1: expected a request line"},
		{"garbage between requests", get + "Host: localhost:8080\n", []schema.Request{wantGet}, "line 6: expected a request line"},
		{"input ends inside the headers", "GET /a HTTP/1.1\nHost: x\n", nil, "line 2: input ends inside the headers"},
		{"input ends before the body", "POST /a HTTP/1.1\nContent-Length: 3\n\n", nil, "line 3: input ends before the body"},
		{"bad Content-Length", "POST /a HTTP/1.1\nContent-Length: abc\n\nx\n", nil, "line 2: bad Content-Length"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var got []schema.Request
			var err error
			for req, e := range p.Parse(strings.NewReader(tt.input)) {
				if e != nil {
					err = e
					break
				}
				got = append(got, req)
			}
			if tt.wantErr == "" && err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if tt.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tt.wantErr)) {
				t.Fatalf("error = %v, want it to contain %q", err, tt.wantErr)
			}
			if len(got) != len(tt.want) {
				t.Fatalf("got %d requests, want %d: %+v", len(got), len(tt.want), got)
			}
			for i := range got {
				if got[i] != tt.want[i] {
					t.Errorf("request %d:\n got %+v\nwant %+v", i, got[i], tt.want[i])
				}
			}
		})
	}
}

// If Parse ignored yield's false and called yield again, Go would panic with
// "range function continued iteration after function for loop body returned
// false", and this test would fail.
func TestParseStopsWhenTheCallerBreaks(t *testing.T) {
	const get = "GET /a HTTP/1.1\n\n"
	for range (Parser{}).Parse(strings.NewReader(get + get + get)) {
		break
	}
}
