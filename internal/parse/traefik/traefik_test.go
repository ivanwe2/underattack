package traefik

import (
	"os"
	"strings"
	"testing"
	"time"

	"github.com/ivanwe2/underattack/internal/schema"
)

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

func TestSample(t *testing.T) {
	in, err := os.ReadFile("testdata/sample.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	got, err := collect(string(in))
	if err != nil {
		t.Fatal(err)
	}
	want := []schema.Request{
		{Time: time.Date(2026, 12, 13, 21, 4, 5, 123456789, time.UTC), Client: "192.0.2.10", Method: "GET",
			Path: "/rest/products/search", Query: "q=apple", Status: 200, Source: Source},
		{Time: time.Date(2026, 12, 13, 21, 4, 6, 0, time.UTC), Client: "192.0.2.66", Method: "GET",
			Path: "/rest/products/search", Query: "q=%27))%20UNION%20SELECT%20id%20FROM%20Users--", Status: 500, Source: Source},
		{Time: time.Date(2026, 12, 13, 21, 4, 7, 500000000, time.UTC), Client: "192.0.2.66", Method: "POST",
			Path: "/rest/user/login", Status: 401, HasBody: true, Source: Source},
	}
	if len(got) != len(want) {
		t.Fatalf("got %d requests, want %d", len(got), len(want))
	}
	for i := range got {
		// time.Time is compared with Equal: == would also compare the location.
		if !got[i].Time.Equal(want[i].Time) {
			t.Errorf("request %d: Time = %v, want %v", i, got[i].Time, want[i].Time)
		}
		got[i].Time, want[i].Time = time.Time{}, time.Time{}
		if got[i] != want[i] {
			t.Errorf("request %d:\n got %+v\nwant %+v", i, got[i], want[i])
		}
		if got[i].Label != schema.LabelUnknown {
			t.Errorf("request %d: Label = %v, want unknown (live traffic has no label)", i, got[i].Label)
		}
	}
}

func TestErrors(t *testing.T) {
	tests := []struct{ name, input, wantErr string }{
		{"broken JSON", `{"RequestMethod":"GET",` + "\n", "line 1: unexpected end of JSON input"},
		{"JSON, but not an access log entry", `{"level":"info","msg":"Configuration loaded"}` + "\n", "line 1: not an access log entry"},
		{"bad time", `{"RequestMethod":"GET","RequestPath":"/","StartUTC":"yesterday"}` + "\n", "line 1: parsing time"},
		{"error on a later line", `{"RequestMethod":"GET","RequestPath":"/"}` + "\n\n{\n", "line 3:"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := collect(tt.input)
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("error = %v, want it to contain %q", err, tt.wantErr)
			}
		})
	}
}

// TestKubectlCapture reads lines as the lab capture saves them (P5): real lines
// from smoke run s1, with documentation addresses in place of the cluster's.
func TestKubectlCapture(t *testing.T) {
	in, err := os.ReadFile("testdata/kubectl.log")
	if err != nil {
		t.Fatal(err)
	}
	read := func(p Parser) []schema.Request {
		t.Helper()
		var got []schema.Request
		for req, err := range p.Parse(strings.NewReader(string(in))) {
			if err != nil {
				t.Fatal(err)
			}
			got = append(got, req)
		}
		return got
	}

	got := read(Parser{Host: "juice-shop.homelab.internal"})
	want := []schema.Request{
		{Time: time.Date(2026, 12, 17, 17, 9, 45, 677690216, time.UTC), Client: "192.0.2.10", Method: "GET",
			Path: "/rest/products/search", Query: "q=banana%20%26%20kiwi", Status: 200, Source: Source},
		{Time: time.Date(2026, 12, 17, 17, 11, 20, 279544929, time.UTC), Client: "192.0.2.10", Method: "POST",
			Path: "/api/Users/", Status: 201, HasBody: true, Source: Source},
		{Time: time.Date(2026, 12, 17, 17, 9, 50, 258520814, time.UTC), Client: "192.0.2.20", Method: "GET",
			Path: "/rest/admin/application-version", Status: 200, Source: Source},
		// the same request as the first, on a line without kubectl's prefix
		{Time: time.Date(2026, 12, 17, 17, 9, 45, 677690216, time.UTC), Client: "192.0.2.10", Method: "GET",
			Path: "/rest/products/search", Query: "q=banana%20%26%20kiwi", Status: 200, Source: Source},
	}
	if len(got) != len(want) {
		t.Fatalf("got %d requests, want %d (Traefik's text line and the other host skipped)", len(got), len(want))
	}
	for i := range got {
		if !got[i].Time.Equal(want[i].Time) {
			t.Errorf("request %d: Time = %v, want %v", i, got[i].Time, want[i].Time)
		}
		got[i].Time, want[i].Time = time.Time{}, time.Time{}
		if got[i] != want[i] {
			t.Errorf("request %d:\n got %+v\nwant %+v", i, got[i], want[i])
		}
	}

	if all := read(Parser{}); len(all) != 5 {
		t.Errorf("without Host: %d requests, want 5 (the other host's request too)", len(all))
	}
}

func TestStripKubectl(t *testing.T) {
	tests := []struct{ in, want string }{
		{`[pod/traefik-1/traefik] 2026-12-17T17:09:45.684306127Z {"a":1}`, `{"a":1}`},
		{`2026-12-17T17:09:45Z {"a":1}`, `{"a":1}`},    // --timestamps only
		{`[pod/traefik-1/traefik] {"a":1}`, `{"a":1}`}, // --prefix only
		{`{"a":1} {"b":2}`, `{"a":1} {"b":2}`},         // nothing to strip
		{`GET /a HTTP/1.1`, `GET /a HTTP/1.1`},
	}
	for _, tt := range tests {
		if got := string(stripKubectl([]byte(tt.in))); got != tt.want {
			t.Errorf("stripKubectl(%q) = %q, want %q", tt.in, got, tt.want)
		}
	}
}

func TestParseLine(t *testing.T) {
	p := Parser{Host: "juice-shop.homelab.internal"}
	line := `{"StartUTC":"2026-12-20T12:00:00.5Z","ClientHost":"10.0.0.1","RequestHost":"juice-shop.homelab.internal",` +
		`"RequestMethod":"POST","RequestPath":"/rest/user/login","DownstreamStatus":401,"RequestContentSize":40}`
	req, ok, err := p.ParseLine([]byte("2026-12-20T12:00:00.600000000Z " + line))
	if err != nil || !ok {
		t.Fatalf("got ok=%v, err=%v", ok, err)
	}
	if req.Method != "POST" || req.Path != "/rest/user/login" || req.Status != 401 || !req.HasBody ||
		!req.Time.Equal(time.Date(2026, 12, 20, 12, 0, 0, 5e8, time.UTC)) {
		t.Errorf("got %+v", req)
	}
	for _, skip := range []string{"", "time=... level=info msg=started", strings.Replace(line, "juice-shop", "grafana", 1)} {
		if _, ok, err := p.ParseLine([]byte(skip)); ok || err != nil {
			t.Errorf("%q: got ok=%v, err=%v, want it skipped", skip, ok, err)
		}
	}
	if _, _, err := p.ParseLine([]byte(`{"level":"info"}`)); err == nil {
		t.Error("JSON that isn't an access log: got no error")
	}
}
