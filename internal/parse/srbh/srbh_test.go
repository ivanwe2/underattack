package srbh

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"flag"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/ivanwe2/underattack/internal/schema"
)

var update = flag.Bool("update", false, "rewrite the golden files in testdata/")

// collect runs the parser over input and returns the requests and the first error.
func collect(input string) ([]schema.Request, error) {
	var got []schema.Request
	for req, err := range (Parser{}).Parse(strings.NewReader(input)) {
		if err != nil {
			return got, err
		}
		got = append(got, req)
	}
	return got, nil
}

// TestGolden parses testdata/sample.csv (7 invented rows under the real header:
// benign, SQL injection, a two-label CONNECT, a POST with a body, a '?' inside the
// query, an absolute-URL target, and a row empty except for its label).
func TestGolden(t *testing.T) {
	in, err := os.ReadFile("testdata/sample.csv")
	if err != nil {
		t.Fatal(err)
	}
	got, err := collect(string(in))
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
	in, err := os.ReadFile("testdata/sample.csv")
	if err != nil {
		t.Fatal(err)
	}
	header, err := csv.NewReader(bytes.NewReader(in)).Read()
	if err != nil {
		t.Fatal(err)
	}
	// file builds a CSV from a header and one row: a valid benign request
	// with the given cells changed.
	file := func(header []string, change map[string]string) string {
		row := make([]string, len(header))
		for i, name := range header {
			switch {
			case name == "timestamp":
				row[i] = "03/Aug/2021:10:00:00 +0200"
			case name == normalColumn:
				row[i] = "1"
			case i > slices.Index(header, normalColumn):
				row[i] = "0"
			}
			if v, ok := change[name]; ok {
				row[i] = v
			}
		}
		var b strings.Builder
		w := csv.NewWriter(&b)
		w.Write(header)
		w.Write(row)
		w.Flush()
		return b.String()
	}
	withoutClient := slices.DeleteFunc(slices.Clone(header), func(s string) bool { return s == "src_ip" })

	tests := []struct {
		name, input, wantErr string
	}{
		{"valid row", file(header, nil), ""},
		{"missing column", file(withoutClient, nil), `missing columns ["src_ip"]`},
		{"extra column after the labels", file(append(slices.Clone(header), "notes"), nil), `column 39 ("notes") is not a CAPEC label column`},
		{"bad timestamp", file(header, map[string]string{"timestamp": "2020-07-17 12:23:34"}), "line 2: timestamp"},
		{"bad status code", file(header, map[string]string{"response_http_status_code": "OK"}), "line 2: status code"},
		{"label is not 0 or 1", file(header, map[string]string{normalColumn: "yes"}), `line 2: 000 - Normal: label value "yes"`},
		{"no label set", file(header, map[string]string{normalColumn: "0"}), "line 2: no label set"},
		{"normal and attack", file(header, map[string]string{"66 - SQL Injection": "1"}), "line 2: labelled both normal and attack (66)"},
		{"too few fields", file(header, nil) + "a,b,c\n", "wrong number of fields"},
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

func TestParseStopsWhenTheCallerBreaks(t *testing.T) {
	in, err := os.ReadFile("testdata/sample.csv")
	if err != nil {
		t.Fatal(err)
	}
	for range (Parser{}).Parse(bytes.NewReader(in)) {
		break
	}
}
