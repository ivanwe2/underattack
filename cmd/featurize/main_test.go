package main

import (
	"bytes"
	"errors"
	"strings"
	"testing"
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
		{name: "known source, not implemented yet", args: []string{"csic"}, wantErr: true},
		{name: "unknown source", args: []string{"nginx"}, wantErr: true, wantUsage: true, wantStderr: "Usage: featurize"},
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
