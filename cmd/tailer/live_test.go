package main

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/ivanwe2/underattack/internal/schema"
	"github.com/ivanwe2/underattack/internal/window"
)

var quiet = slog.New(slog.DiscardHandler)

// logLine is one line as `GetLogs` with Timestamps sends it: the kubelet's time, then Traefik's JSON.
func logLine(at time.Time, method, path string, status int) string {
	return at.Format(time.RFC3339Nano) + " " + fmt.Sprintf(`{"StartUTC":%q,"ClientHost":"10.0.0.1",`+
		`"RequestHost":"juice-shop.homelab.internal","RequestMethod":%q,"RequestPath":%q,"DownstreamStatus":%d}`,
		at.Format(time.RFC3339Nano), method, path, status) + "\n"
}

// fakeSource plays one pod whose stream ends after its lines, as when Traefik restarts. Like Kubernetes, which rounds
// SinceTime down to a second, it sends lines from before since too; follow has to skip them.
type fakeSource struct {
	mu     sync.Mutex
	lines  string
	sinces []time.Time // one per follow call
}

func (f *fakeSource) pods(ctx context.Context) ([]string, error) { return []string{"traefik-a"}, nil }

func (f *fakeSource) follow(ctx context.Context, pod string, since time.Time) (io.ReadCloser, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.sinces = append(f.sinces, since)
	return io.NopCloser(strings.NewReader(f.lines)), nil
}

func TestFollow(t *testing.T) {
	src := &fakeSource{lines: logLine(noon, "GET", "/old", 200) +
		"not a log line\n" +
		"2026-12-20T12:00:01Z time=... level=info msg=Traefik's own text log\n" +
		logLine(noon.Add(2*time.Second), "GET", "/rest/products/search", 200) +
		strings.Replace(logLine(noon.Add(3*time.Second), "GET", "/", 200), "juice-shop", "grafana", 1) +
		logLine(noon.Add(4*time.Second), "POST", "/rest/user/login", 401)}
	lines := make(chan schema.Request, 10)
	m := newMetrics("test", "w.json")
	last, err := follow(context.Background(), src, "traefik-a", noon, lines, m, quiet)
	if err != nil {
		t.Fatal(err)
	}
	close(lines)
	var got []string
	for r := range lines {
		got = append(got, r.Method+" "+r.Path)
	}
	if want := []string{"GET /rest/products/search", "POST /rest/user/login"}; strings.Join(got, ", ") != strings.Join(want, ", ") {
		t.Errorf("sent %v, want %v (the line at since is skipped, other hosts too)", got, want)
	}
	if !last.Equal(noon.Add(4 * time.Second)) {
		t.Errorf("last = %v, want the last line's time", last)
	}
	if n := testutil.ToFloat64(m.badLines); n != 1 {
		t.Errorf("%v bad lines, want 1", n)
	}
}

func TestWatchPodsRestartsWithoutRepeating(t *testing.T) {
	src := &fakeSource{lines: logLine(noon.Add(time.Second), "GET", "/a", 200) + logLine(noon.Add(2*time.Second), "GET", "/b", 200)}
	lines := make(chan schema.Request, 10)
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	watchPods(ctx, src, noon, liveConfig{podsEvery: 20 * time.Millisecond}, lines, newMetrics("test", "w.json"), quiet)
	close(lines)
	n := 0
	for range lines {
		n++
	}
	src.mu.Lock()
	defer src.mu.Unlock()
	if len(src.sinces) < 2 {
		t.Fatalf("followed %d times, want the stream restarted after it ended", len(src.sinces))
	}
	if !src.sinces[0].Equal(noon) || !src.sinces[1].Equal(noon.Add(2*time.Second)) {
		t.Errorf("since = %v, want the start, then the last line read", src.sinces[:2])
	}
	if n != 2 {
		t.Errorf("%d requests sent, want 2: a restart must not repeat lines", n)
	}
}

func TestScoreAndWindows(t *testing.T) {
	info := goodInfo()
	threshold := 15.0 // the fake scores a row with its first feature, the path's length: /rest/user/login is 16
	info.Threshold, info.MaxRows = &threshold, 1000
	svc, err := newService(context.Background(), fakeService(t, info, nil).URL)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	lines, events, ticks := make(chan schema.Request), make(chan window.Event), make(chan time.Time)
	m := newMetrics(svc.model, "windows.json")
	go scoreLoop(ctx, svc, lines, events, liveConfig{batchWait: 10 * time.Millisecond, retries: 1}, m, quiet)
	// The one-minute model counts only failed logins; the five-minute model only flagged requests.
	models := window.Models{OneMinute: window.Model{Weights: []float64{0, 0, 10}, Bias: -20},
		FiveMinutes: window.Model{Weights: []float64{0, 0, 0}, Bias: -20}}
	done := make(chan struct{})
	go func() { windowLoop(ctx, models, events, ticks, 5*time.Second, m); close(done) }()

	for s := range 12 { // 12 failed logins in the minute after noon, and 12 harmless requests
		at := noon.Add(time.Duration(s*5) * time.Second)
		lines <- schema.Request{Time: at, Method: "POST", Path: "/rest/user/login", Status: 401}
		lines <- schema.Request{Time: at, Method: "GET", Path: "/", Status: 200}
	}
	deadline := time.Now().Add(2 * time.Second)
	for testutil.ToFloat64(m.scoredTotal) < 24 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	ticks <- noon.Add(65 * time.Second) // scores the windows that end at 12:01:00
	ticks <- noon.Add(65 * time.Second) // a second tick: the first one's metrics are surely set
	cancel()
	<-done

	if got := testutil.ToFloat64(m.requests.WithLabelValues("1m")); got != 24 {
		t.Errorf("%v requests in the last minute, want 24", got)
	}
	if got := testutil.ToFloat64(m.failedLogins.WithLabelValues("1m")); got != 12 {
		t.Errorf("%v failed logins, want 12", got)
	}
	if got := testutil.ToFloat64(m.flagged.WithLabelValues("1m")); got != 12 {
		t.Errorf("%v flagged, want the 12 logins", got)
	}
	if p := testutil.ToFloat64(m.p.WithLabelValues("1m")); p < 0.99 {
		t.Errorf("P for the minute = %v, want an alarm", p)
	}
	if p := testutil.ToFloat64(m.p.WithLabelValues("5m")); p > 0.01 {
		t.Errorf("P for five minutes = %v, want none", p)
	}
}

func TestBatchDroppedWhenTheServiceFails(t *testing.T) {
	info := goodInfo()
	info.MaxRows = 1000
	var fail bool
	var mu sync.Mutex
	mux := http.NewServeMux()
	ok := fakeService(t, info, nil)
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if fail && r.URL.Path == "/predict" {
			http.Error(w, "down", http.StatusServiceUnavailable)
			return
		}
		resp, err := http.Get(ok.URL + r.URL.Path)
		if err != nil {
			t.Error(err)
			return
		}
		defer resp.Body.Close()
		io.Copy(w, resp.Body)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	svc, err := newService(context.Background(), srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	fail = true
	mu.Unlock()
	m := newMetrics(svc.model, "w.json")
	ctx, cancel := context.WithCancel(context.Background())
	lines, events := make(chan schema.Request, 3), make(chan window.Event, 3)
	for range 3 {
		lines <- schema.Request{Time: noon, Method: "GET", Path: "/"}
	}
	done := make(chan struct{})
	go func() {
		scoreLoop(ctx, svc, lines, events, liveConfig{batchWait: 10 * time.Millisecond, retries: 1}, m, quiet)
		close(done)
	}()
	deadline := time.Now().Add(2 * time.Second)
	for testutil.ToFloat64(m.droppedTotal) < 3 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	cancel()
	<-done
	if got := testutil.ToFloat64(m.droppedTotal); got != 3 {
		t.Errorf("%v requests dropped, want 3", got)
	}
	if got := testutil.ToFloat64(m.modelErrors); got < 1 {
		t.Errorf("%v model errors, want at least 1", got)
	}
	if len(events) != 0 {
		t.Errorf("%d events sent for a dropped batch", len(events))
	}
}

func TestConnectGivesUpOnAMismatch(t *testing.T) {
	info := goodInfo()
	info.SchemaVersion = "2"
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	start := time.Now()
	if _, err := connect(ctx, fakeService(t, info, nil).URL, quiet); err == nil || !strings.Contains(err.Error(), "feature schema") {
		t.Errorf("got %v, want the schema error", err)
	}
	if time.Since(start) > 500*time.Millisecond {
		t.Error("it waited: a model service that doesn't fit should fail at once")
	}
}

func TestMetricsEndpoint(t *testing.T) {
	m := newMetrics("lab-fastai-v3", "/config/windows-lab-fastai-v3.json")
	m.setWindows(window.Counts{Requests: 300}, window.Counts{Requests: 1500}, window.Score{OneMinute: 0.25, FiveMinutes: 0.75}, noon)
	srv := httptest.NewServer(m.handler())
	defer srv.Close()
	resp, err := http.Get(srv.URL + "/metrics")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	for _, want := range []string{
		`underattack_p_under_attack{window="1m"} 0.25`,
		`underattack_p_under_attack{window="5m"} 0.75`,
		`underattack_window_requests{window="5m"} 1500`,
		`underattack_info{model="lab-fastai-v3",window_models="windows-lab-fastai-v3.json"} 1`,
		"go_goroutines",
	} {
		if !strings.Contains(string(body), want) {
			t.Errorf("/metrics has no %q", want)
		}
	}
}
