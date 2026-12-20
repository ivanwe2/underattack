package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/ivanwe2/underattack/internal/features"
)

// fakeService answers like the model service: GET /model with info, POST /predict with each row's first feature as
// its score, so a test can tell the rows apart. calls counts the /predict calls.
func fakeService(t *testing.T, info modelInfo, calls *atomic.Int64) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("GET /model", func(w http.ResponseWriter, r *http.Request) { json.NewEncoder(w).Encode(info) })
	mux.HandleFunc("POST /predict", func(w http.ResponseWriter, r *http.Request) {
		if calls != nil {
			calls.Add(1)
		}
		var req predictRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.SchemaVersion != features.SchemaVersion {
			http.Error(w, "bad request", http.StatusConflict)
			return
		}
		if len(req.Rows) > info.MaxRows {
			http.Error(w, "too many rows", http.StatusUnprocessableEntity)
			return
		}
		resp := predictResponse{Model: info.Model}
		for _, row := range req.Rows {
			resp.PAttack = append(resp.PAttack, row[0])
		}
		json.NewEncoder(w).Encode(resp)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

func goodInfo() modelInfo {
	threshold := 0.5
	return modelInfo{Model: "test-model", SchemaVersion: features.SchemaVersion, FeatureNames: features.Names(),
		Threshold: &threshold, MaxRows: 2}
}

func TestServicePredict(t *testing.T) {
	var calls atomic.Int64
	srv := fakeService(t, goodInfo(), &calls)
	s, err := newService(context.Background(), srv.URL+"/")
	if err != nil {
		t.Fatal(err)
	}
	if s.model != "test-model" || s.threshold != 0.5 || s.maxRows != 2 {
		t.Errorf("service = %+v", s)
	}
	rows := [][]float64{{0.1}, {0.2}, {0.3}, {0.4}, {0.5}}
	got, err := s.predict(context.Background(), rows)
	if err != nil {
		t.Fatal(err)
	}
	if want := []float64{0.1, 0.2, 0.3, 0.4, 0.5}; !equalFloats(got, want) {
		t.Errorf("scores %v, want %v in the same order", got, want)
	}
	if calls.Load() != 3 {
		t.Errorf("%d calls for 5 rows with max_rows 2, want 3", calls.Load())
	}
}

func TestServiceRefuses(t *testing.T) {
	tests := []struct {
		name    string
		change  func(*modelInfo)
		wantErr string
	}{
		{"another schema version", func(i *modelInfo) { i.SchemaVersion = "2" }, "feature schema"},
		{"features in another order", func(i *modelInfo) {
			i.FeatureNames[0], i.FeatureNames[1] = i.FeatureNames[1], i.FeatureNames[0]
		}, "feature names"},
		{"no threshold", func(i *modelInfo) { i.Threshold = nil }, "no alarm threshold"},
		{"no max_rows", func(i *modelInfo) { i.MaxRows = 0 }, "max_rows"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			info := goodInfo()
			tt.change(&info)
			_, err := newService(context.Background(), fakeService(t, info, nil).URL)
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Errorf("got %v, want an error about %q", err, tt.wantErr)
			}
		})
	}
}

func TestServiceErrorMessage(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "feature schema '2' sent", http.StatusConflict)
	}))
	defer srv.Close()
	_, err := newService(context.Background(), srv.URL)
	if err == nil || !strings.Contains(err.Error(), "409") || !strings.Contains(err.Error(), "feature schema '2' sent") {
		t.Errorf("got %v, want the status and the service's message", err)
	}
}

func equalFloats(a, b []float64) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func writeFile(t *testing.T, path, text string) {
	t.Helper()
	if err := writeBytes(path, []byte(text)); err != nil {
		t.Fatal(err)
	}
}
