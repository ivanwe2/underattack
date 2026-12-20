package window

import (
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestFeatures(t *testing.T) {
	tests := []struct {
		name string
		c    Counts
		want []float64
	}{
		{"an empty window gives zeros, not NaN", Counts{}, []float64{0, 0, 0}},
		{"no requests flagged", Counts{Requests: 300}, []float64{0, 0, 0}},
		{"one in a hundred flagged", Counts{Requests: 100, Flagged: 1}, []float64{math.Log(2), math.Log(2), 0}},
		{"three failed logins", Counts{Requests: 10, FailedLogins: 3}, []float64{0, 0, math.Log(4)}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := tt.c.Features()
			if len(got) != len(FeatureNames) {
				t.Fatalf("%d features, want %d", len(got), len(FeatureNames))
			}
			for i := range got {
				if math.Abs(got[i]-tt.want[i]) > 1e-12 {
					t.Errorf("%s = %v, want %v", FeatureNames[i], got[i], tt.want[i])
				}
			}
		})
	}
}

func TestModelP(t *testing.T) {
	if got := (Model{Weights: []float64{0, 0, 0}}).P([]float64{5, 5, 5}); got != 0.5 {
		t.Errorf("zero weights: got %v, want 0.5", got)
	}
	m := Model{Weights: []float64{1, 2, 3}, Bias: -6}
	if got := m.P([]float64{1, 1, 1}); got != 0.5 {
		t.Errorf("z = 0: got %v, want 0.5", got)
	}
	if got := m.P([]float64{0, 0, 0}); math.Abs(got-1/(1+math.Exp(6))) > 1e-15 {
		t.Errorf("z = -6: got %v", got)
	}
	if got := (Model{Weights: []float64{1000}}).P([]float64{1}); got != 1 {
		t.Errorf("a huge z: got %v, want 1", got)
	}
}

func writeFile(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "window-models.json")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

const good = `{"features": ["log_flagged", "log_flagged_pct", "log_failed_logins"],
	"one_minute": {"weights": [1, 2, 3], "bias": -4},
	"five_minutes": {"weights": [0.5, 0.5, 0.5], "bias": -1}}`

func TestLoad(t *testing.T) {
	m, err := Load(writeFile(t, good))
	if err != nil {
		t.Fatal(err)
	}
	if m.OneMinute.Bias != -4 || m.FiveMinutes.Weights[2] != 0.5 {
		t.Errorf("loaded %+v", m)
	}
}

func TestLoadRefuses(t *testing.T) {
	tests := []struct {
		name, content, wantErr string
	}{
		{"not JSON", `{`, "unexpected end"},
		{"other features", strings.Replace(good, "log_failed_logins", "failed_logins", 1), "features"},
		{"features in another order", strings.Replace(good, `"log_flagged", "log_flagged_pct"`, `"log_flagged_pct", "log_flagged"`, 1), "features"},
		{"a weight missing", strings.Replace(good, "[1, 2, 3]", "[1, 2]", 1), "weights"},
		{"a model missing", `{"features": ["log_flagged", "log_flagged_pct", "log_failed_logins"], "one_minute": {"weights": [1, 2, 3]}}`, "weights"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := Load(writeFile(t, tt.content))
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Errorf("got error %v, want one that mentions %q", err, tt.wantErr)
			}
		})
	}
	if _, err := Load(filepath.Join(t.TempDir(), "missing.json")); err == nil {
		t.Error("a missing file: got no error")
	}
}

func TestScore(t *testing.T) {
	// the one-minute model looks only at failed logins, the five-minute model only at flagged requests
	m := Models{
		OneMinute:   Model{Weights: []float64{0, 0, 10}, Bias: -20},
		FiveMinutes: Model{Weights: []float64{10, 0, 0}, Bias: -20},
	}
	b := NewBuckets()
	for s := range 300 { // a flagged request every 10 seconds for five minutes: 30 in all, 6 in the last minute
		b.Add(Event{Time: noon.Add(time.Duration(s) * time.Second), Flagged: s%10 == 0})
	}
	got := m.Score(b, noon.Add(5*time.Minute))
	if got.OneMinute > 0.01 || got.FiveMinutes < 0.99 {
		t.Errorf("got %+v, want the five-minute window to raise the alarm alone", got)
	}
	if got.P() != got.FiveMinutes {
		t.Errorf("P() = %v, want the higher one, %v", got.P(), got.FiveMinutes)
	}
}
