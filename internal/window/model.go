package window

import (
	"encoding/json"
	"fmt"
	"math"
	"os"
	"slices"
	"time"
)

// FeatureNames are the inputs of the window models, in order (D50).
var FeatureNames = []string{"log_flagged", "log_flagged_pct", "log_failed_logins"}

// Features turns a window's totals into the inputs of a window model. The logarithm
// keeps a flood of requests from drowning out everything else.
func (c Counts) Features() []float64 {
	pct := 0.0
	if c.Requests > 0 {
		pct = 100 * float64(c.Flagged) / float64(c.Requests)
	}
	return []float64{
		math.Log1p(float64(c.Flagged)),
		math.Log1p(pct),
		math.Log1p(float64(c.FailedLogins)),
	}
}

// Model is one logistic regression, fitted in Python (D12).
type Model struct {
	Weights []float64 `json:"weights"`
	Bias    float64   `json:"bias"`
}

// P returns the probability that a window with these features is an attack.
func (m Model) P(x []float64) float64 {
	z := m.Bias
	for i, w := range m.Weights {
		z += w * x[i]
	}
	return 1 / (1 + math.Exp(-z))
}

// Models are the two window models, as the training writes them to JSON.
type Models struct {
	Features    []string `json:"features"`
	OneMinute   Model    `json:"one_minute"`
	FiveMinutes Model    `json:"five_minutes"`
}

// Load reads the window models and checks that they expect FeatureNames.
func Load(path string) (Models, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return Models{}, err
	}
	var m Models
	if err := json.Unmarshal(data, &m); err != nil {
		return Models{}, fmt.Errorf("%s: %w", path, err)
	}
	if !slices.Equal(m.Features, FeatureNames) {
		return Models{}, fmt.Errorf("%s: features %v, want %v", path, m.Features, FeatureNames)
	}
	if len(m.OneMinute.Weights) != len(FeatureNames) || len(m.FiveMinutes.Weights) != len(FeatureNames) {
		return Models{}, fmt.Errorf("%s: each model needs %d weights", path, len(FeatureNames))
	}
	return m, nil
}

// Score is P(under attack) at one moment, from each window.
type Score struct {
	OneMinute   float64
	FiveMinutes float64
}

// P is the higher of the two: either window can raise the alarm (D51).
func (s Score) P() float64 {
	return max(s.OneMinute, s.FiveMinutes)
}

// Score scores the windows that end at end.
func (m Models) Score(b *Buckets, end time.Time) Score {
	return Score{
		OneMinute:   m.OneMinute.P(b.Sum(end, time.Minute).Features()),
		FiveMinutes: m.FiveMinutes.P(b.Sum(end, 5*time.Minute).Features()),
	}
}
