package parse_test

// This file checks the parsers on the real datasets: every request is parsed
// and the counts match docs/datasets.md. It's an external test package
// (parse_test, not parse) because it imports the parsers, which import parse:
// an in-package test would be an import cycle.

import (
	"errors"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ivanwe2/underattack/internal/parse"
	"github.com/ivanwe2/underattack/internal/parse/csic"
	"github.com/ivanwe2/underattack/internal/parse/modsec"
	"github.com/ivanwe2/underattack/internal/parse/srbh"
	"github.com/ivanwe2/underattack/internal/schema"
)

// rawDir is data/raw at the repo root; go test runs in internal/parse.
var rawDir = filepath.Join("..", "..", "data", "raw")

// open opens a dataset file, or skips the test when it's missing (CI has no
// datasets) or when -short is set.
func open(t *testing.T, name string) *os.File {
	t.Helper()
	if testing.Short() {
		t.Skip("real datasets are skipped with -short")
	}
	f, err := os.Open(filepath.Join(rawDir, name))
	if errors.Is(err, fs.ErrNotExist) {
		t.Skipf("%s not found: run scripts/download_datasets.sh", name)
	}
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.Close() })
	return f
}

// count parses the whole file and counts requests by key(req).
func count(t *testing.T, p parse.Parser, name string, key func(schema.Request) []string) map[string]int {
	t.Helper()
	f := open(t, name)
	start := time.Now()
	counts := map[string]int{}
	for req, err := range p.Parse(f) {
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		counts["total"]++
		for _, k := range key(req) {
			counts[k]++
		}
	}
	t.Logf("%s: %d requests in %v", name, counts["total"], time.Since(start).Round(time.Millisecond))
	return counts
}

func check(t *testing.T, name string, got, want map[string]int) {
	t.Helper()
	if !maps.Equal(got, want) {
		t.Errorf("%s:\n got %v\nwant %v", name, got, want)
	}
}

// csicKey: the method, "+query" if there is a query, "+body" if there is a body.
func csicKey(r schema.Request) []string {
	k := r.Method
	if r.Query != "" {
		k += "+query"
	}
	if r.HasBody {
		k += "+body"
	}
	return []string{k, r.Label.String()}
}

func TestRealCSIC(t *testing.T) {
	normal := map[string]int{"total": 36000, "benign": 36000, "GET": 20000, "GET+query": 8000, "POST+body": 8000}
	tests := []struct {
		file   string
		parser csic.Parser
		want   map[string]int
	}{
		{"normalTrafficTraining.txt", csic.Parser{Label: schema.LabelBenign, Source: "csic-train-normal"}, normal},
		{"normalTrafficTest.txt", csic.Parser{Label: schema.LabelBenign, Source: "csic-test-normal"}, normal},
		{"anomalousTrafficTest.txt", csic.Parser{Label: schema.LabelAttack, Source: "csic-test-anomalous"},
			map[string]int{"total": 25065, "attack": 25065, "GET": 5479, "GET+query": 9609, "POST+body": 9580, "PUT+body": 397}},
	}
	for _, tt := range tests {
		t.Run(tt.file, func(t *testing.T) {
			name := filepath.Join("csic2010", tt.file)
			check(t, name, count(t, tt.parser, name, csicKey), tt.want)
		})
	}
}

func TestRealSRBH(t *testing.T) {
	name := filepath.Join("srbh2020", "data_capec_multilabel.csv")
	got := count(t, srbh.Parser{}, name, func(r schema.Request) []string {
		k := []string{r.Label.String()}
		if strings.Contains(r.AttackType, ";") {
			k = append(k, "multi-label")
		}
		if r.HasBody {
			k = append(k, "body")
		}
		if r.Time.IsZero() {
			k = append(k, "no time")
		}
		if r.Method == "" && r.Path == "" && r.Query == "" {
			k = append(k, "empty request")
		}
		if !strings.HasPrefix(r.Path, "/") {
			k = append(k, "path not starting with /")
		}
		return k
	})
	check(t, name, got, map[string]int{
		"total":                    907815,
		"benign":                   525195,
		"attack":                   382620,
		"multi-label":              9238,
		"body":                     26743,
		"no time":                  2,
		"empty request":            2,
		"path not starting with /": 477, // 453 CONNECT host:port, 6 absolute URLs, junk targets, the 2 empty rows
	})
}

// TestRealModSec parses all 30 daily logs straight from owasp.zip. The counts
// were made independently in Python on 2026-12-15 (P3 step 3.1).
func TestRealModSec(t *testing.T) {
	if testing.Short() {
		t.Skip("real datasets are skipped with -short")
	}
	archive := filepath.Join(rawDir, "modsec-30day", "owasp.zip")
	if _, err := os.Stat(archive); errors.Is(err, fs.ErrNotExist) {
		t.Skip("owasp.zip not found: run scripts/download_datasets.sh")
	}
	days, err := modsec.Days(archive)
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	got := map[string]int{"days": len(days)}
	for _, d := range days {
		rc, err := d.Open()
		if err != nil {
			t.Fatal(err)
		}
		for r, err := range (modsec.Parser{Source: "modsec"}).Parse(rc) {
			if err != nil {
				t.Fatalf("%s: %v", d.Name, err)
			}
			got["total"]++
			got[r.Label.String()]++
			if r.Method == "GET" || r.Method == "POST" || r.Method == "HEAD" {
				got[r.Method]++
			}
			if r.HasBody {
				got["body"]++
			}
			if r.Query != "" {
				got["query"]++
			}
			if strings.Contains(r.AttackType, "444444@") {
				got["bad-bot rule"]++
			}
			if r.Status == 403 {
				got["status 403"]++
			}
		}
		rc.Close()
	}
	t.Logf("modsec: %d requests in %v", got["total"], time.Since(start).Round(time.Millisecond))
	check(t, "owasp.zip", got, map[string]int{
		"days": 30, "total": 151845, "attack": 151845, "GET": 135713, "POST": 15456, "HEAD": 516,
		// 8,969 targets contain "?": 5 of them are "/wp-config.php.?", whose query is empty.
		"body": 15810, "query": 8964, "bad-bot rule": 49432, "status 403": 48498,
	})
}
