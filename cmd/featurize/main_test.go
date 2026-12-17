package main

import (
	"archive/zip"
	"bytes"
	"compress/gzip"
	"encoding/csv"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/ivanwe2/underattack/internal/features"
	"github.com/ivanwe2/underattack/internal/parse/csic"
	"github.com/ivanwe2/underattack/internal/parse/modsec"
)

// TestRun is table-driven: each row is one case, and the loop below runs
// every row as its own subtest (go test -run 'TestRun/help' runs just one).
func TestRun(t *testing.T) {
	tests := []struct {
		name       string
		args       []string
		wantErr    bool
		wantUsage  bool   // the error must be a usage error (exit status 2)
		wantStdout string // substring expected on stdout; "" means don't care
		wantStderr string // substring expected on stderr; "" means don't care
	}{
		{name: "no args", args: nil, wantErr: true, wantUsage: true, wantStderr: "Usage: featurize"},
		{name: "help", args: []string{"--help"}, wantStdout: "Usage: featurize"},
		{name: "source help", args: []string{"csic", "-h"}, wantStderr: "-out"},
		{name: "traefik needs a run", args: []string{"traefik"}, wantErr: true, wantUsage: true},
		{name: "traefik run not captured", args: []string{"traefik", "-run", "zz", "-lab", t.TempDir()}, wantErr: true},
		{name: "unknown source", args: []string{"nginx"}, wantErr: true, wantUsage: true, wantStderr: "Usage: featurize"},
		{name: "unknown flag", args: []string{"csic", "-bogus"}, wantErr: true, wantUsage: true},
		{name: "extra argument", args: []string{"srbh", "extra"}, wantErr: true, wantUsage: true},
		{name: "missing input", args: []string{"srbh", "-in", "does-not-exist.csv", "-out", t.TempDir()}, wantErr: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			err := run(tt.args, &stdout, &stderr)

			if (err != nil) != tt.wantErr {
				t.Fatalf("run(%q) error = %v, wantErr %v", tt.args, err, tt.wantErr)
			}
			if got := errors.Is(err, errUsage); got != tt.wantUsage {
				t.Errorf("errors.Is(err, errUsage) = %v, want %v (err: %v)", got, tt.wantUsage, err)
			}
			if !strings.Contains(stdout.String(), tt.wantStdout) {
				t.Errorf("stdout = %q, want it to contain %q", stdout.String(), tt.wantStdout)
			}
			if !strings.Contains(stderr.String(), tt.wantStderr) {
				t.Errorf("stderr = %q, want it to contain %q", stderr.String(), tt.wantStderr)
			}
		})
	}
}

// readCSV reads a gzipped CSV written by featurize.
func readCSV(t *testing.T, path string) [][]string {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	zr, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	rows, err := csv.NewReader(zr).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	return rows
}

// column returns one column of rows (header excluded) by its header name.
func column(t *testing.T, rows [][]string, name string) []string {
	t.Helper()
	i := slices.Index(rows[0], name)
	if i < 0 {
		t.Fatalf("no column %q", name)
	}
	var col []string
	for _, r := range rows[1:] {
		col = append(col, r[i])
	}
	return col
}

// count returns how often each value occurs in col.
func count(col []string) map[string]int {
	m := map[string]int{}
	for _, v := range col {
		m[v]++
	}
	return m
}

func TestCSIC(t *testing.T) {
	// The CSIC parser's sample, copied under the three real file names.
	in := t.TempDir()
	sample, err := os.ReadFile(filepath.Join("..", "..", "internal", "parse", "csic", "testdata", "sample.txt"))
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"normalTrafficTraining.txt", "normalTrafficTest.txt", "anomalousTrafficTest.txt"} {
		if err := os.WriteFile(filepath.Join(in, name), sample, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	out := t.TempDir()
	var stdout bytes.Buffer
	if err := run([]string{"csic", "-in", in, "-out", out}, &stdout, &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	if want := "csic: 21 requests (14 benign, 7 attack; 6 with a body)"; !strings.Contains(stdout.String(), want) {
		t.Errorf("stdout = %q, want it to contain %q", stdout.String(), want)
	}

	rows := readCSV(t, filepath.Join(out, "csic.features.csv.gz"))
	if want := append(features.Names(), metaColumns...); !slices.Equal(rows[0], want) {
		t.Errorf("header = %q, want %q", rows[0], want)
	}
	if len(rows) != 22 {
		t.Fatalf("got %d rows, want a header and 21 requests", len(rows))
	}
	if got, want := count(column(t, rows, "label")), map[string]int{"0": 14, "1": 7}; !maps.Equal(got, want) {
		t.Errorf("labels = %v, want %v", got, want)
	}
	if got, want := count(column(t, rows, "source")), map[string]int{"csic-train-normal": 7, "csic-test-normal": 7, "csic-test-anomalous": 7}; !maps.Equal(got, want) {
		t.Errorf("sources = %v, want %v", got, want)
	}
	if got := column(t, rows, "query")[2]; got != "id=7%27%20OR%20%271%27%3D%271&lang=en" {
		t.Errorf("row 3 query = %q, want the raw query", got)
	}

	// features.json names the feature columns, in order, with the version.
	b, err := os.ReadFile(filepath.Join(out, "features.json"))
	if err != nil {
		t.Fatal(err)
	}
	var sf schemaFile
	if err := json.Unmarshal(b, &sf); err != nil {
		t.Fatal(err)
	}
	if sf.SchemaVersion != features.SchemaVersion || !slices.Equal(sf.Names, features.Names()) {
		t.Errorf("features.json = %+v, want version %s and Names()", sf, features.SchemaVersion)
	}
	entries, _ := os.ReadDir(out)
	if len(entries) != 2 {
		t.Errorf("output directory holds %d files, want 2 (no temporary files left)", len(entries))
	}
}

func TestSRBH(t *testing.T) {
	out := t.TempDir()
	in := filepath.Join("..", "..", "internal", "parse", "srbh", "testdata", "sample.csv")
	if err := run([]string{"srbh", "-in", in, "-out", out}, &bytes.Buffer{}, &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	rows := readCSV(t, filepath.Join(out, "srbh.features.csv.gz"))
	if len(rows) != 8 {
		t.Fatalf("got %d rows, want a header and 7 requests", len(rows))
	}
	times := column(t, rows, "time")
	if times[0] != "2021-08-03T08:00:00Z" || times[6] != "" {
		t.Errorf("time column = %q: want UTC (+0200 converted) and empty for the empty row", times)
	}
	if got := column(t, rows, "attack_type")[2]; got != "272;274" {
		t.Errorf("row 3 attack_type = %q, want 272;274", got)
	}
}

// TestModSec builds a two-day archive shaped like owasp.zip from the parser's
// sample log and checks that featurize reads it without unpacking, in date order.
func TestModSec(t *testing.T) {
	log, err := os.ReadFile(filepath.Join("..", "..", "internal", "parse", "modsec", "testdata", "sample.log"))
	if err != nil {
		t.Fatal(err)
	}
	archive := filepath.Join(t.TempDir(), "owasp.zip")
	f, err := os.Create(archive)
	if err != nil {
		t.Fatal(err)
	}
	zw := zip.NewWriter(f)
	for _, day := range []string{"01-Aug-2025", "31-Jul-2025"} { // stored out of date order
		w, err := zw.Create(day + "/" + modsec.LogName)
		if err != nil {
			t.Fatal(err)
		}
		w.Write(log)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	f.Close()

	out := t.TempDir()
	var stdout bytes.Buffer
	if err := run([]string{"modsec", "-in", archive, "-out", out}, &stdout, &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(stdout.String(), "modsec: 6 requests (0 benign, 6 attack; 2 with a body)") {
		t.Errorf("summary = %q", stdout.String())
	}
	rows := readCSV(t, filepath.Join(out, "modsec.features.csv.gz"))
	sources := column(t, rows, "source")
	if len(sources) != 6 || sources[0] != "modsec-2025-07-31" || sources[5] != "modsec-2025-08-01" {
		t.Errorf("source column = %q, want 31 Jul first", sources)
	}
	if got := column(t, rows, "attack_type")[2]; got != "901001@- 930130@REQUEST_FILENAME" {
		t.Errorf("row 3 attack_type = %q", got)
	}
}

func TestFailedRunLeavesNoFile(t *testing.T) {
	// A CSV whose only row has no label set: the parser stops with an error.
	in := filepath.Join(t.TempDir(), "broken.csv")
	sample, err := os.ReadFile(filepath.Join("..", "..", "internal", "parse", "srbh", "testdata", "sample.csv"))
	if err != nil {
		t.Fatal(err)
	}
	header, _, _ := strings.Cut(string(sample), "\n")
	row := strings.Repeat(",", 24) + strings.Repeat("0,", 13) + "0\n" // every label column 0
	if err := os.WriteFile(in, []byte(header+"\n"+row), 0o644); err != nil {
		t.Fatal(err)
	}
	out := t.TempDir()
	err = run([]string{"srbh", "-in", in, "-out", out}, &bytes.Buffer{}, &bytes.Buffer{})
	if err == nil || !strings.Contains(err.Error(), "no label set") {
		t.Fatalf("error = %v, want it to contain %q", err, "no label set")
	}
	if entries, _ := os.ReadDir(out); len(entries) != 0 {
		t.Errorf("output directory holds %v after a failed run, want nothing", entries)
	}
}

func TestUnknownLabelIsRefused(t *testing.T) {
	in := filepath.Join("..", "..", "internal", "parse", "csic", "testdata", "sample.txt")
	_, err := writeFeatures(filepath.Join(t.TempDir(), "x.csv.gz"), []input{{path: in, parser: csic.Parser{}}}) // no Label set
	if err == nil || !strings.Contains(err.Error(), "request 1: label is unknown") {
		t.Fatalf("error = %v, want an unknown-label error for request 1", err)
	}
}

// TestLab featurizes a captured run: the parser's fixture (real lines from smoke run s1, documentation
// addresses) with a sources.csv that names one benign and one attack source.
func TestLab(t *testing.T) {
	lab, out := t.TempDir(), t.TempDir()
	dir := filepath.Join(lab, "t1")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	capture, err := os.ReadFile(filepath.Join("..", "..", "internal", "parse", "traefik", "testdata", "kubectl.log"))
	if err != nil {
		t.Fatal(err)
	}
	write := func(name, text string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("traefik.log", string(capture))
	// 192.0.2.10 is trafficgen until 17:10:00, so its 17:11:20 request matches no source and is dropped.
	write("sources.csv", "pod,ip,source,start,end\n"+
		"trafficgen-t1-a,192.0.2.10,trafficgen,2026-12-17T17:09:40Z,2026-12-17T17:10:00Z\n"+
		"sqlmap-t1-b,192.0.2.20,sqlmap,2026-12-17T17:09:45Z,2026-12-17T17:09:55Z\n")

	var stdout, stderr bytes.Buffer
	if err := run([]string{"traefik", "-run", "t1", "-lab", lab, "-out", out}, &stdout, &stderr); err != nil {
		t.Fatalf("run: %v (stderr %q)", err, stderr.String())
	}
	if !strings.Contains(stdout.String(), "3 requests (2 benign, 1 attack; 0 with a body), 1 dropped") {
		t.Errorf("stdout = %q", stdout.String())
	}
	rows := readCSV(t, filepath.Join(out, "lab-t1.features.csv.gz"))
	if got := count(column(t, rows, "source")); !maps.Equal(got, map[string]int{"lab-t1-trafficgen": 2, "lab-t1-sqlmap": 1}) {
		t.Errorf("sources = %v", got)
	}
	if got := count(column(t, rows, "label")); !maps.Equal(got, map[string]int{"0": 2, "1": 1}) {
		t.Errorf("labels = %v", got)
	}
	if got := count(column(t, rows, "attack_type")); !maps.Equal(got, map[string]int{"": 2, "sqlmap": 1}) {
		t.Errorf("attack types = %v", got)
	}
	if got := column(t, rows, "query")[0]; got != "q=banana%20%26%20kiwi" {
		t.Errorf("query = %q, want it as Traefik logged it", got)
	}
	for _, name := range []string{"label", "source", "attack_type"} {
		if slices.Contains(features.Names(), name) {
			t.Errorf("%q is a feature", name)
		}
	}
}

func TestLabErrors(t *testing.T) {
	tests := []struct{ name, sources, wantErr string }{
		{"unknown source", "pod,ip,source,start,end\np,192.0.2.10,wget,2026-12-17T17:09:40Z,2026-12-17T17:12:00Z\n", `unknown source "wget"`},
		{"two sources at once", "pod,ip,source,start,end\n" +
			"a,192.0.2.10,trafficgen,2026-12-17T17:09:40Z,2026-12-17T17:12:00Z\n" +
			"b,192.0.2.10,ffuf,2026-12-17T17:09:40Z,2026-12-17T17:12:00Z\n", "matches two sources"},
		{"nothing matches", "pod,ip,source,start,end\np,192.0.2.99,trafficgen,2026-12-17T17:09:40Z,2026-12-17T17:12:00Z\n", "no request matched"},
		{"wrong header", "name,ip\n", "header must be"},
	}
	capture, err := os.ReadFile(filepath.Join("..", "..", "internal", "parse", "traefik", "testdata", "kubectl.log"))
	if err != nil {
		t.Fatal(err)
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			lab, out := t.TempDir(), t.TempDir()
			dir := filepath.Join(lab, "t1")
			if err := os.MkdirAll(dir, 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, "traefik.log"), capture, 0o644); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, "sources.csv"), []byte(tt.sources), 0o644); err != nil {
				t.Fatal(err)
			}
			err := run([]string{"traefik", "-run", "t1", "-lab", lab, "-out", out}, io.Discard, io.Discard)
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("error = %v, want it to contain %q", err, tt.wantErr)
			}
			if _, err := os.Stat(filepath.Join(out, "lab-t1.features.csv.gz")); err == nil {
				t.Error("a failed run left a feature file behind")
			}
		})
	}
}
