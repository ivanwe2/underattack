package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ivanwe2/underattack/internal/schema"
	"github.com/ivanwe2/underattack/internal/window"
)

func writeBytes(path string, b []byte) error { return os.WriteFile(path, b, 0o644) }

// TestScore replays the parser's fixture (real lines from smoke run s1, documentation addresses) through a fake
// model service, labelled like featurize's test: two benign requests, one sqlmap, one dropped.
func TestScore(t *testing.T) {
	labDir := t.TempDir()
	dir := filepath.Join(labDir, "t1")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	capture, err := os.ReadFile(filepath.Join("..", "..", "internal", "parse", "traefik", "testdata", "kubectl.log"))
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(dir, "traefik.log"), string(capture))
	writeFile(t, filepath.Join(dir, "sources.csv"), "pod,ip,source,start,end\n"+
		"trafficgen-t1-a,192.0.2.10,trafficgen,2026-12-17T17:09:40Z,2026-12-17T17:10:00Z\n"+
		"sqlmap-t1-b,192.0.2.20,sqlmap,2026-12-17T17:09:45Z,2026-12-17T17:09:55Z\n")
	info := goodInfo()
	info.MaxRows = 1000
	srv := fakeService(t, info, nil)
	out := filepath.Join(t.TempDir(), "events.csv")

	var stdout, stderr bytes.Buffer
	if err := run(context.Background(), []string{"score", "-run", "t1", "-lab", labDir, "-service", srv.URL, "-out", out},
		&stdout, &stderr); err != nil {
		t.Fatalf("%v (stderr %q)", err, stderr.String())
	}
	if !strings.Contains(stdout.String(), "3 requests, 1 attacks") || !strings.Contains(stdout.String(), "1 dropped") {
		t.Errorf("stdout = %q", stdout.String())
	}
	evs, err := readEvents(out)
	if err != nil {
		t.Fatal(err)
	}
	sources := map[string]int{}
	for i, e := range evs {
		sources[e.Source]++
		if e.Attack != (e.Source == "sqlmap") {
			t.Errorf("row %d: source %s, attack %v", i, e.Source, e.Attack)
		}
		if e.Flagged != (e.PAttack > 0.5) {
			t.Errorf("row %d: score %v, flagged %v with threshold 0.5", i, e.PAttack, e.Flagged)
		}
		if i > 0 && e.Time.Before(evs[i-1].Time) {
			t.Errorf("row %d is earlier than row %d", i, i-1)
		}
	}
	if sources["trafficgen"] != 2 || sources["sqlmap"] != 1 {
		t.Errorf("sources = %v", sources)
	}
}

func TestFailedLogin(t *testing.T) {
	for _, tt := range []struct {
		method, path string
		status       int
		want         bool
	}{
		{"POST", "/rest/user/login", 401, true},
		{"POST", "/rest/user/login", 200, false},
		{"GET", "/rest/user/login", 401, false},
		{"POST", "/rest/user/whoami", 401, false},
	} {
		r := requestFor(tt.method, tt.path, tt.status)
		if got := failedLogin(r); got != tt.want {
			t.Errorf("%s %s %d: got %v, want %v", tt.method, tt.path, tt.status, got, tt.want)
		}
	}
}

var noon = time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)

func ev(seconds float64, attack bool, source string) scored {
	return scored{Event: window.Event{Time: noon.Add(time.Duration(seconds * float64(time.Second))), Attack: attack,
		Flagged: attack}, Source: source}
}

func TestEventsRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "events.csv")
	in := []scored{ev(5, false, "trafficgen"), ev(1.25, true, "sqlmap")}
	in[0].FailedLogin, in[0].PAttack, in[1].PAttack = true, 0.0123456789, 0.987654321
	if err := writeEvents(path, in); err != nil {
		t.Fatal(err)
	}
	got, err := readEvents(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0] != in[1] || !got[1].Time.Equal(in[0].Time) || got[1].FailedLogin != true || got[1].PAttack != in[0].PAttack {
		t.Errorf("read back %+v, wrote %+v (sorted by time)", got, in)
	}
}

func TestWindowRowsEdges(t *testing.T) {
	// A request at 12:00:09.9 belongs to the first bucket, one at 12:00:10 to the second.
	rows := windowRows([]scored{ev(9.9, false, ""), ev(10, false, ""), ev(75, false, "")}, nil)
	if len(rows) != 8 || !rows[0].End.Equal(noon.Add(10*time.Second)) || !rows[7].End.Equal(noon.Add(80*time.Second)) {
		t.Fatalf("%d rows from %v to %v, want 8 from 12:00:10 to 12:01:20", len(rows), rows[0].End, rows[len(rows)-1].End)
	}
	for i, want := range []int{1, 2, 2, 2, 2, 2, 1, 1} { // the 12:00:09.9 request leaves the minute at 12:01:10
		if rows[i].One.Requests != want {
			t.Errorf("row %d (%s): %d requests in the last minute, want %d", i, rows[i].End.Format("15:04:05"),
				rows[i].One.Requests, want)
		}
	}
}

func TestAddOverlay(t *testing.T) {
	base := []scored{ev(0, false, "trafficgen"), ev(600, false, "trafficgen")}
	ov := []scored{ev(1000, true, "sqlmap"), ev(1001, true, "sqlmap"), ev(1010, true, "sqlmap"), ev(1002, true, "nikto"),
		ev(1003, false, "trafficgen")}
	got, err := addOverlay(base, ov, "sqlmap", 10, 2*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	var at []float64
	for _, e := range got {
		at = append(at, e.Time.Sub(noon).Seconds())
	}
	// sqlmap only, from 2 minutes in, ten times slower: 120, 130, 220; nikto and the benign request stay out.
	if want := []float64{0, 120, 130, 220, 600}; !equalFloats(at, want) {
		t.Errorf("times %v, want %v", at, want)
	}
	cut, _ := addOverlay(base, ov, "sqlmap", 60, 2*time.Minute) // 120, 180, 720: the last is past the end
	if len(cut) != 4 {
		t.Errorf("%d requests, want the one after the end cut off", len(cut))
	}
	if _, err := addOverlay(base, ov, "hydra", 1, 0); err == nil {
		t.Error("a tool that isn't in the file: got no error")
	}
}

func requestFor(method, path string, status int) schema.Request {
	return schema.Request{Method: method, Path: path, Status: status}
}

func TestWriteWindows(t *testing.T) {
	path := filepath.Join(t.TempDir(), "windows.csv")
	m := window.Models{OneMinute: window.Model{Weights: []float64{1, 0, 0}}, FiveMinutes: window.Model{Weights: []float64{0, 0, 0}}}
	if err := writeWindows(path, windowRows([]scored{ev(1, true, "sqlmap"), ev(2, false, "trafficgen")}, &m)); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(b)), "\n")
	want := []string{
		"end,requests_1m,flagged_1m,failed_logins_1m,attacks_1m,requests_5m,flagged_5m,failed_logins_5m,attacks_5m," +
			"1m_log_flagged,1m_log_flagged_pct,1m_log_failed_logins,5m_log_flagged,5m_log_flagged_pct,5m_log_failed_logins,p_1m,p_5m,p",
		// one flagged request of two: log(2), log(51); P = sigmoid(log 2) = 2/3 for the minute, 0.5 for five minutes
		"2026-12-20T12:00:10Z,2,1,0,1,2,1,0,1,0.6931471805599453,3.9318256327243257,0,0.6931471805599453,3.9318256327243257,0," +
			"0.6666666666666666,0.5,0.6666666666666666",
	}
	if len(lines) != 2 || lines[0] != want[0] || lines[1] != want[1] {
		t.Errorf("got\n%s\nwant\n%s", strings.Join(lines, "\n"), strings.Join(want, "\n"))
	}
}
