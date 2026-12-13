package csic

import (
	"bytes"
	"encoding/json"
	"flag"
	"os"
	"testing"

	"github.com/ivanwe2/underattack/internal/schema"
)

// update rewrites the golden files: go test ./internal/parse/csic/ -update
var update = flag.Bool("update", false, "rewrite the golden files in testdata/")

// TestGolden parses a whole sample file and compares the result with the
// reviewed output in testdata/sample.golden.json.
func TestGolden(t *testing.T) {
	f, err := os.Open("testdata/sample.txt")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()

	var got []schema.Request
	for req, err := range (Parser{Label: schema.LabelAttack, Source: "csic-sample"}).Parse(f) {
		if err != nil {
			t.Fatal(err)
		}
		got = append(got, req)
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false) // keep & < > readable; JSON escapes them by default
	enc.SetIndent("", "  ")
	if err := enc.Encode(got); err != nil {
		t.Fatal(err)
	}
	out := buf.Bytes()

	const golden = "testdata/sample.golden.json"
	if *update {
		if err := os.WriteFile(golden, out, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(golden)
	if err != nil {
		t.Fatalf("%v (run the test with -update to create it)", err)
	}
	if !bytes.Equal(out, want) {
		t.Errorf("the output differs from %s: run the test with -update, then review it with git diff", golden)
	}
}
