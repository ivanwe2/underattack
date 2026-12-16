package main

import (
	"context"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync/atomic"
	"testing"
	"time"
)

func TestPick(t *testing.T) {
	journeys := []journey{{Name: "a", Weight: 3}, {Name: "b", Weight: 1}}
	rng := rand.New(rand.NewPCG(1, 0))
	counts := map[string]int{}
	for range 4000 {
		counts[pick(rng, journeys).Name]++
	}
	if counts["a"] < 2850 || counts["a"] > 3150 { // 3000 expected
		t.Errorf("weights 3:1 over 4000 picks: %v", counts)
	}
}

func TestSameSeedSameJourneys(t *testing.T) {
	tpl, err := loadTemplates(templatesJSON)
	if err != nil {
		t.Fatal(err)
	}
	names := func(seed int64) []string {
		u := newUser(3, config{seed: seed})
		var out []string
		for range 20 {
			out = append(out, pick(u.rng, tpl.Journeys).Name)
		}
		return out
	}
	if !slices.Equal(names(1), names(1)) {
		t.Error("the same seed gave different journeys")
	}
	if slices.Equal(names(1), names(2)) {
		t.Error("different seeds gave the same 20 journeys")
	}
}

func TestBrowse(t *testing.T) {
	var registers, requests atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		switch r.URL.Path {
		case "/register":
			registers.Add(1)
			fmt.Fprint(w, `{"data":{"id":7}}`)
		case "/login":
			fmt.Fprint(w, `{"authentication":{"token":"tok"}}`)
		default:
			fmt.Fprint(w, "ok")
		}
	}))
	defer srv.Close()
	tpl, err := loadTemplates([]byte(`{
                "user_values": {"password": ["pw1", "pw2"]},
                "step_values": {"product": [1, 2, 3]},
                "steps": {
                        "register": [{"method": "POST", "path": "/register", "body": "{\"password\":{password}}", "save": {"user_id": "data.id"}}],
                        "login": [{"method": "POST", "path": "/login", "save": {"token": "authentication.token"}}],
                        "product": [{"method": "GET", "path": "/product/{product}?t={rand}&d={date}"}]
                },
                "once": ["register"],
                "journeys": [{"name": "shop", "weight": 1, "steps": ["register", "login", "product"]}]
        }`))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 300*time.Millisecond)
	defer cancel()
	ticker := time.NewTicker(time.Millisecond)
	defer ticker.Stop()

	u := newUser(0, config{target: srv.URL, host: "juice-shop.test", seed: 1}) // think 0: no pauses
	u.browse(ctx, tpl, ticker.C, slog.New(slog.DiscardHandler))

	if u.errors != 0 || u.journeys < 3 {
		t.Fatalf("%d journeys, %d errors; want several journeys and no errors", u.journeys, u.errors)
	}
	if registers.Load() != 1 {
		t.Errorf("registered %d times, want once", registers.Load())
	}
	if u.statuses[200] != u.requests || int64(u.requests) > requests.Load() {
		t.Errorf("user counted %d requests (%v), server got %d", u.requests, u.statuses, requests.Load())
	}
}

func TestPause(t *testing.T) {
	u := newUser(0, config{think: 2 * time.Second})
	for range 1000 {
		if p := u.pause(); p < time.Second || p >= 3*time.Second {
			t.Fatalf("pause %s outside [1s, 3s)", p)
		}
	}
}
