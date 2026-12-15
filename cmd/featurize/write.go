package main

import (
	"bufio"
	"compress/gzip"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"github.com/ivanwe2/underattack/internal/features"
	"github.com/ivanwe2/underattack/internal/schema"
)

// metaColumns follow the feature columns in every row. They are never features
// (D7, D8): the label is the training target, the rest is for error analysis.
// P3 picks the training columns from features.json, never from this header.
var metaColumns = []string{"label", "attack_type", "source", "has_body", "time", "method", "path", "query"}

// stats counts what was written.
type stats struct {
	rows, benign, attack, withBody int
}

// writeFeatures parses every input in order and writes one CSV row per request
// to the gzipped file at path. It writes a temporary file first and renames it
// at the end, so a failed run never leaves a half-written file behind.
func writeFeatures(path string, inputs []input) (st stats, err error) {
	tmp, err := os.CreateTemp(filepath.Dir(path), filepath.Base(path)+".tmp-*")
	if err != nil {
		return st, err
	}
	defer func() {
		if err != nil { // err is the named result: this sees every failed return below
			tmp.Close()
			os.Remove(tmp.Name())
		}
	}()

	// Three writers stacked: CSV text -> gzip -> a 1 MB buffer -> the file.
	bw := bufio.NewWriterSize(tmp, 1<<20)
	zw := gzip.NewWriter(bw)
	cw := csv.NewWriter(zw)

	if err := cw.Write(append(features.Names(), metaColumns...)); err != nil {
		return st, err
	}
	for _, in := range inputs {
		if err := writeInput(cw, in, &st); err != nil {
			return st, err
		}
	}

	// Flush and close from the top of the stack down: each layer pushes its
	// last bytes into the one below. Skipping one loses the end of the file.
	cw.Flush()
	if err := cw.Error(); err != nil {
		return st, err
	}
	if err := zw.Close(); err != nil {
		return st, err
	}
	if err := bw.Flush(); err != nil {
		return st, err
	}
	if err := tmp.Chmod(0o644); err != nil { // CreateTemp makes files private (0600)
		return st, err
	}
	if err := tmp.Close(); err != nil {
		return st, err
	}
	return st, os.Rename(tmp.Name(), path)
}

// writeInput writes the rows of one input file.
func writeInput(cw *csv.Writer, in input, st *stats) error {
	open := in.open
	if open == nil {
		open = func() (io.ReadCloser, error) { return os.Open(in.path) }
	}
	f, err := open()
	if err != nil {
		return err
	}
	defer f.Close()

	n := 0
	for req, err := range in.parser.Parse(f) {
		if err != nil {
			return fmt.Errorf("%s: %w", in.path, err)
		}
		n++
		var label string
		switch req.Label {
		case schema.LabelBenign:
			label = "0"
			st.benign++
		case schema.LabelAttack:
			label = "1"
			st.attack++
		default: // training data must be labelled (P2 plan, section 7)
			return fmt.Errorf("%s: request %d: label is %v", in.path, n, req.Label)
		}
		if req.HasBody {
			st.withBody++
		}
		if err := cw.Write(record(req, label)); err != nil {
			return err
		}
		st.rows++
	}
	return nil
}

// record is one CSV row: the features in Names order, then metaColumns.
func record(req schema.Request, label string) []string {
	v := features.Extract(req.Method, req.Path, req.Query)
	rec := make([]string, 0, len(v)+len(metaColumns))
	for _, x := range v {
		// 'g' with precision -1: the shortest text that reads back as the same
		// float64, so 3 is "3" and 1/3 keeps all its digits.
		rec = append(rec, strconv.FormatFloat(x, 'g', -1, 64))
	}
	ts := ""
	if !req.Time.IsZero() {
		ts = req.Time.UTC().Format(time.RFC3339)
	}
	hasBody := "0"
	if req.HasBody {
		hasBody = "1"
	}
	return append(rec, label, req.AttackType, req.Source, hasBody, ts, req.Method, req.Path, req.Query)
}

// schemaFile is features.json: the contract between this program, training
// (P3) and the model service (P7).
type schemaFile struct {
	SchemaVersion string   `json:"schema_version"`
	Names         []string `json:"names"`
}

func writeSchema(path string) error {
	b, err := json.MarshalIndent(schemaFile{features.SchemaVersion, features.Names()}, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(b, '\n'), 0o644)
}
