package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/ivanwe2/underattack/internal/features"
)

// service is a client for the model service (P7).
type service struct {
	base      string
	client    *http.Client
	model     string  // the per-request model's name, e.g. lab-fastai-v3
	threshold float64 // a request is flagged when its score is above it
	maxRows   int     // per call
}

// modelInfo is the answer to GET /model.
type modelInfo struct {
	Model         string   `json:"model"`
	SchemaVersion string   `json:"schema_version"`
	FeatureNames  []string `json:"feature_names"`
	Threshold     *float64 `json:"threshold"` // a pointer, so a missing threshold is nil rather than 0
	MaxRows       int      `json:"max_rows"`
}

type predictRequest struct {
	SchemaVersion string      `json:"schema_version"`
	Rows          [][]float64 `json:"rows"`
}

type predictResponse struct {
	Model   string    `json:"model"`
	PAttack []float64 `json:"p_attack"`
}

// newService asks the model service which model it runs, and refuses one that expects other features than the ones
// this binary computes (D6: feature parity is checked, not assumed).
func newService(ctx context.Context, base string) (*service, error) {
	s := &service{base: strings.TrimRight(base, "/"), client: &http.Client{Timeout: 30 * time.Second}}
	var info modelInfo
	if err := s.call(ctx, http.MethodGet, "/model", nil, &info); err != nil {
		return nil, err
	}
	switch {
	case info.SchemaVersion != features.SchemaVersion:
		return nil, &mismatchError{fmt.Sprintf("feature schema %q, this tailer computes %q", info.SchemaVersion, features.SchemaVersion)}
	case !slices.Equal(info.FeatureNames, features.Names()):
		return nil, &mismatchError{fmt.Sprintf("its %d feature names differ from this tailer's", len(info.FeatureNames))}
	case info.Threshold == nil:
		return nil, &mismatchError{fmt.Sprintf("%s has no alarm threshold", info.Model)}
	case info.MaxRows < 1:
		return nil, &mismatchError{fmt.Sprintf("max_rows is %d", info.MaxRows)}
	}
	s.model, s.threshold, s.maxRows = info.Model, *info.Threshold, info.MaxRows
	return s, nil
}

// mismatchError: the model service answers, but doesn't fit this tailer. Waiting won't fix that, unlike a service
// that isn't up yet.
type mismatchError struct{ msg string }

func (e *mismatchError) Error() string { return "model service: " + e.msg }

// predict scores the feature vectors, in calls of at most maxRows, and returns one score per row in the same order.
func (s *service) predict(ctx context.Context, rows [][]float64) ([]float64, error) {
	out := make([]float64, 0, len(rows))
	for chunk := range slices.Chunk(rows, s.maxRows) {
		var resp predictResponse
		if err := s.call(ctx, http.MethodPost, "/predict", predictRequest{features.SchemaVersion, chunk}, &resp); err != nil {
			return nil, err
		}
		if resp.Model != s.model {
			return nil, fmt.Errorf("model service: now runs %s, started with %s", resp.Model, s.model)
		}
		if len(resp.PAttack) != len(chunk) {
			return nil, fmt.Errorf("model service: %d scores for %d rows", len(resp.PAttack), len(chunk))
		}
		out = append(out, resp.PAttack...)
	}
	return out, nil
}

// call sends one request; body, if not nil, goes as JSON, and the JSON answer is decoded into into.
func (s *service) call(ctx context.Context, method, path string, body, into any) error {
	var r io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}
		r = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, s.base+path, r)
	if err != nil {
		return err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := s.client.Do(req)
	if err != nil {
		return fmt.Errorf("model service: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
		return fmt.Errorf("model service: %s %s: %s: %s", method, path, resp.Status, bytes.TrimSpace(msg))
	}
	if err := json.NewDecoder(resp.Body).Decode(into); err != nil {
		return fmt.Errorf("model service: %s %s: %w", method, path, err)
	}
	return nil
}
