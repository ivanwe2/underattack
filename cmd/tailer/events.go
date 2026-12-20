package main

import (
	"encoding/csv"
	"fmt"
	"net/http"
	"os"
	"slices"
	"strconv"
	"time"

	"github.com/ivanwe2/underattack/internal/schema"
	"github.com/ivanwe2/underattack/internal/window"
)

// loginPath is Juice Shop's login API; it answers a wrong password with 401.
const loginPath = "/rest/user/login"

// failedLogin is the third window number (D50). The status is used only here, in the window layer: it is a response
// field and never a per-request feature (D7).
func failedLogin(r schema.Request) bool {
	return r.Method == http.MethodPost && r.Path == loginPath && r.Status == http.StatusUnauthorized
}

// scored is one request after the model service: the window event, and where it came from.
type scored struct {
	window.Event
	Source  string // lab runs: the traffic source (trafficgen, sqlmap, ...)
	PAttack float64
}

var eventsHeader = []string{"time", "source", "attack", "p_attack", "flagged", "failed_login"}

func bit(b bool) string {
	if b {
		return "1"
	}
	return "0"
}

// writeEvents writes scored requests as CSV, one row per request.
func writeEvents(path string, evs []scored) error {
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	w := csv.NewWriter(f)
	w.Write(eventsHeader)
	for _, e := range evs {
		w.Write([]string{e.Time.UTC().Format(time.RFC3339Nano), e.Source, bit(e.Attack),
			strconv.FormatFloat(e.PAttack, 'g', -1, 64), bit(e.Flagged), bit(e.FailedLogin)})
	}
	w.Flush()
	if err := w.Error(); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// readEvents reads what writeEvents wrote, sorted by time.
func readEvents(path string) ([]scored, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	rows, err := csv.NewReader(f).ReadAll()
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if len(rows) == 0 || !slices.Equal(rows[0], eventsHeader) {
		return nil, fmt.Errorf("%s: header must be %v", path, eventsHeader)
	}
	out := make([]scored, 0, len(rows)-1)
	for i, row := range rows[1:] {
		t, err := time.Parse(time.RFC3339Nano, row[0])
		if err != nil {
			return nil, fmt.Errorf("%s: row %d: %w", path, i+2, err)
		}
		p, err := strconv.ParseFloat(row[3], 64)
		if err != nil {
			return nil, fmt.Errorf("%s: row %d: %w", path, i+2, err)
		}
		out = append(out, scored{
			Event:   window.Event{Time: t, Attack: row[2] == "1", Flagged: row[4] == "1", FailedLogin: row[5] == "1"},
			Source:  row[1],
			PAttack: p,
		})
	}
	slices.SortStableFunc(out, func(a, b scored) int { return a.Time.Compare(b.Time) })
	return out, nil
}
