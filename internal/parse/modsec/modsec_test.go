package modsec

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"flag"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ivanwe2/underattack/internal/schema"
)

var update = flag.Bool("update", false, "rewrite the golden files in testdata/")

// collect runs the parser over input and returns the requests and the first error.
func collect(input string) ([]schema.Request, error) {
	var got []schema.Request
	for req, err := range (Parser{Source: "test"}).Parse(strings.NewReader(input)) {
		if err != nil {
			return got, err
		}
		got = append(got, req)
	}
	return got, nil
}

func sample(t *testing.T) string {
	t.Helper()
	in, err := os.ReadFile("testdata/sample.log")
	if err != nil {
		t.Fatal(err)
	}
	return string(in)
}

// TestGolden parses testdata/sample.log: three invented transactions. A GET with
// a query and a rule logged twice; a POST with a body (section C), an id that
// isn't hex, and the three ways of naming the matched variable; a path with a
// space, an anonymized segment, a response body quoting another transaction's
// boundary, and a message that names no variable.
func TestGolden(t *testing.T) {
	got, err := collect(sample(t))
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(got); err != nil {
		t.Fatal(err)
	}
	const golden = "testdata/sample.golden.json"
	if *update {
		if err := os.WriteFile(golden, buf.Bytes(), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(golden)
	if err != nil {
		t.Fatalf("%v (run the test with -update to create it)", err)
	}
	if !bytes.Equal(buf.Bytes(), want) {
		t.Errorf("the output differs from %s: run the test with -update, then review it with git diff", golden)
	}
}

func TestErrors(t *testing.T) {
	valid := sample(t)
	first := valid[:strings.Index(valid, "--G0e1f2a3-A--")] // the first transaction alone
	tests := []struct {
		name, input, wantErr string
	}{
		{"valid", valid, ""},
		{"empty file", "", ""},
		{"text before the first transaction", "hello\n" + first, `line 1: expected a transaction start`},
		{"file ends inside a transaction", strings.Replace(first, "--1a2b3c4d-Z--", "", 1), "has no Z section: the file ends"},
		{"next transaction starts before Z", strings.Replace(valid, "--1a2b3c4d-Z--", "", 1), "line 20: transaction 1a2b3c4d (line 1) has no Z section"},
		{"bad timestamp", strings.Replace(first, "[05/Aug/2025:10:00:00 +0200]", "[2025-08-05 10:00:00]", 1), "transaction 1a2b3c4d (line 1): section A"},
		{"not a request line", strings.Replace(first, " HTTP/1.1\nHost", "\nHost", 1), "section B: not a request line"},
		{"no rule messages", strings.ReplaceAll(first, "Message: ", "Note: "), "section H has no rule messages"},
		{"line over the limit", strings.Replace(first, "Host: shop.example", "Host: "+strings.Repeat("x", maxLine), 1), "token too long"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := collect(tt.input)
			if tt.wantErr == "" && err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if tt.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tt.wantErr)) {
				t.Fatalf("error = %v, want it to contain %q", err, tt.wantErr)
			}
		})
	}
}

// TestLongLine: the dataset has lines up to 82,642 bytes, over bufio.Scanner's
// default 64 KB limit.
func TestLongLine(t *testing.T) {
	in := strings.Replace(sample(t), "log=admin", "log="+strings.Repeat("a", 100_000), 1)
	got, err := collect(in)
	if err != nil || len(got) != 3 {
		t.Fatalf("got %d requests, error %v", len(got), err)
	}
}

func TestParseStopsWhenTheCallerBreaks(t *testing.T) {
	for range (Parser{}).Parse(strings.NewReader(sample(t))) {
		break
	}
}

// TestDays builds a small archive shaped like owasp.zip (folders out of date
// order, plus a file that isn't a log) and reads it back.
func TestDays(t *testing.T) {
	path := filepath.Join(t.TempDir(), "owasp.zip")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	zw := zip.NewWriter(f)
	for _, name := range []string{"02-Aug-2025/", "02-Aug-2025/" + LogName, "31-Jul-2025/" + LogName, "README.txt"} {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if strings.HasSuffix(name, LogName) {
			io.WriteString(w, sample(t))
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	f.Close()

	days, err := Days(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(days) != 2 || days[0].Name != "31-Jul-2025/"+LogName || days[1].Date.Format("2006-01-02") != "2025-08-02" {
		t.Fatalf("days = %+v", days)
	}
	rc, err := days[1].Open()
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, err := range (Parser{}).Parse(rc) {
		if err != nil {
			t.Fatal(err)
		}
		n++
	}
	if err := rc.Close(); err != nil || n != 3 {
		t.Fatalf("read %d requests, close error %v", n, err)
	}

	if _, err := Days(filepath.Join(t.TempDir(), "missing.zip")); err == nil {
		t.Error("Days on a missing file: no error")
	}
}
