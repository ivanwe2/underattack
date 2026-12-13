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
		{"not JSON", "GET /a HTTP/1.1\n", "line 1: invalid character"},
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
