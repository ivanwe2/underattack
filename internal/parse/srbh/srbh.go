// Package srbh parses the SR-BH 2020 dataset (data_capec_multilabel.csv): one
// HTTP request per CSV row, with 14 label columns, "000 - Normal" and the CAPEC
// attack classes. Only the columns read in request are used. Every other request
// header (User-Agent included, D8), the body content (D7) and every response
// field except the status code are ignored on purpose: they leak the label.
package srbh

import (
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"iter"
	"strconv"
	"strings"
	"time"

	"github.com/ivanwe2/underattack/internal/parse"
	"github.com/ivanwe2/underattack/internal/schema"
)

// Source is the Source of every request from this dataset.
const Source = "srbh"

// timeLayout is how SR-BH writes timestamps: 17/Jul/2020:12:23:34 +0100.
// Go layouts are the reference time Mon Jan 2 15:04:05 MST 2006, written in
// the format to parse.
const timeLayout = "02/Jan/2006:15:04:05 -0700"

// normalColumn is the label column for benign requests; every other label
// column is a CAPEC attack class, named "<code> - <name>".
const normalColumn = "000 - Normal"

// Parser parses the SR-BH CSV. The zero value is ready to use.
type Parser struct{}

var _ parse.Parser = Parser{}

// Parse yields one request per CSV row, in file order. Columns are found by
// their header name, so a reordered file still parses and a renamed column
// fails loudly instead of silently reading the wrong field.
func (Parser) Parse(r io.Reader) iter.Seq2[schema.Request, error] {
	return func(yield func(schema.Request, error) bool) {
		cr := csv.NewReader(r)
		cr.ReuseRecord = true // reuse the row slice; the strings in it are new per row, so requests may keep them

		header, err := cr.Read() // also fixes FieldsPerRecord to the header's length
		if err != nil {
			yield(schema.Request{}, fmt.Errorf("reading the header: %w", err))
			return
		}
		cols, err := findColumns(header)
		if err != nil {
			yield(schema.Request{}, err)
			return
		}
		for {
			rec, err := cr.Read()
			if errors.Is(err, io.EOF) {
				return
			}
			if err != nil { // csv errors already name the line
				yield(schema.Request{}, err)
				return
			}
			req, err := cols.request(rec)
			if err != nil {
				line, _ := cr.FieldPos(0)
				yield(schema.Request{}, fmt.Errorf("line %d: %w", line, err))
				return
			}
			if !yield(req, nil) {
				return
			}
		}
	}
}

// columns holds the index of every column the parser reads.
type columns struct {
	time, client, method, target, body, status int
	normal                                     int
	attacks                                    []attackColumn
}

type attackColumn struct {
	index int
	code  string // the CAPEC code, e.g. "66" for "66 - SQL Injection"
}

// findColumns looks up the columns by name in the header row.
func findColumns(header []string) (columns, error) {
	index := make(map[string]int, len(header))
	for i, name := range header {
		index[name] = i
	}
	var c columns
	var missing []string
	for _, f := range []struct {
		name string
		dst  *int
	}{
		{"timestamp", &c.time},
		{"src_ip", &c.client},
		{"request_http_method", &c.method},
		{"request_http_request", &c.target},
		{"request_body", &c.body},
		{"response_http_status_code", &c.status},
		{normalColumn, &c.normal},
	} {
		i, ok := index[f.name]
		if !ok {
			missing = append(missing, f.name)
			continue
		}
		*f.dst = i
	}
	if len(missing) > 0 {
		return columns{}, fmt.Errorf("header: missing columns %q", missing)
	}
	// Attack columns: every "<code> - <name>" after the normal column.
	for i := c.normal + 1; i < len(header); i++ {
		code, _, ok := strings.Cut(header[i], " - ")
		if !ok || code == "" {
			return columns{}, fmt.Errorf("header: column %d (%q) is not a CAPEC label column", i+1, header[i])
		}
		c.attacks = append(c.attacks, attackColumn{index: i, code: code})
	}
	if len(c.attacks) == 0 {
		return columns{}, errors.New("header: no attack label columns after " + strconv.Quote(normalColumn))
	}
	return c, nil
}

// request turns one CSV row into a Request. Empty timestamp or status fields
// give the zero value (two rows of the real file are empty except for labels).
func (c columns) request(rec []string) (schema.Request, error) {
	req := schema.Request{
		Client:  rec[c.client],
		Method:  rec[c.method],
		HasBody: rec[c.body] != "",
		Source:  Source,
	}
	// Raw path and query, split at the first '?'. Targets are kept as written:
	// a few are absolute URLs (proxy probes) or don't start with '/'.
	req.Path, req.Query, _ = strings.Cut(rec[c.target], "?")

	if s := rec[c.time]; s != "" {
		t, err := time.Parse(timeLayout, s)
		if err != nil {
			return schema.Request{}, fmt.Errorf("timestamp: %w", err)
		}
		req.Time = t
	}
	if s := rec[c.status]; s != "" {
		n, err := strconv.Atoi(s)
		if err != nil {
			return schema.Request{}, fmt.Errorf("status code: %w", err)
		}
		req.Status = n
	}

	normal, err := labelSet(rec[c.normal])
	if err != nil {
		return schema.Request{}, fmt.Errorf("%s: %w", normalColumn, err)
	}
	var codes []string
	for _, a := range c.attacks {
		set, err := labelSet(rec[a.index])
		if err != nil {
			return schema.Request{}, fmt.Errorf("label %s: %w", a.code, err)
		}
		if set {
			codes = append(codes, a.code)
		}
	}
	switch {
	case normal && len(codes) == 0:
		req.Label = schema.LabelBenign
	case !normal && len(codes) > 0:
		req.Label = schema.LabelAttack
		req.AttackType = strings.Join(codes, ";")
	case normal:
		return schema.Request{}, fmt.Errorf("labelled both normal and attack (%s)", strings.Join(codes, ";"))
	default:
		return schema.Request{}, errors.New("no label set")
	}
	return req, nil
}

// labelSet parses a label cell, which must be "0" or "1".
func labelSet(s string) (bool, error) {
	switch s {
	case "1":
		return true, nil
	case "0":
		return false, nil
	}
	return false, fmt.Errorf("label value %q, want 0 or 1", s)
}
