package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"strings"
	"time"
)

// userAgent says honestly what sends this traffic. Traefik logs it for
// analysis only; it is never a feature (D8).
const userAgent = "underattack-trafficgen/1.0 (benign lab traffic)"

// user is one virtual user, like one browser: its own connections, its own
// login and its own cache. Only its own goroutine touches it, so it needs no lock.
type user struct {
	id     int
	target string // base URL, without a trailing slash
	host   string // Host header
	think  time.Duration
	client *http.Client
	rng    *rand.Rand        // this user's own random numbers, from -seed and id
	state  map[string]any    // the user's values and the values saved from responses
	etags  map[string]string // path -> ETag of its last 200, sent back as If-None-Match
	done   map[string]bool   // steps this user has finished, for templates' once

	journeys, requests, errors int         // counted for the stop log
	statuses                   map[int]int // response status -> count
}

func newUser(id int, cfg config) *user {
	return &user{
		id:     id,
		target: strings.TrimSuffix(cfg.target, "/"),
		host:   cfg.host,
		think:  cfg.think,
		client: &http.Client{
			Timeout: 15 * time.Second,
			// A transport of its own: its own connection pool, as a separate browser has.
			Transport: http.DefaultTransport.(*http.Transport).Clone(),
		},
		rng:      rand.New(rand.NewPCG(uint64(cfg.seed), uint64(id))),
		state:    map[string]any{},
		etags:    map[string]string{},
		done:     map[string]bool{},
		statuses: map[int]int{},
	}
}

// send makes one request and returns the response status. A 401 or a 500 is
// not an error: it is part of the traffic. Errors are for requests that got
// no answer, and for values that couldn't be saved.
func (u *user) send(ctx context.Context, r request, vals map[string]any) (int, error) {
	path, err := expand(r.Path, vals, false)
	if err != nil {
		return 0, err
	}
	var body io.Reader
	contentType := r.ContentType
	if r.Body != "" {
		text := r.Body
		if contentType == "" { // a JSON body with placeholders
			if text, err = expand(r.Body, vals, true); err != nil {
				return 0, err
			}
			contentType = "application/json"
		}
		body = strings.NewReader(text)
	}

	req, err := http.NewRequestWithContext(ctx, r.Method, u.target+path, body)
	if err != nil {
		return 0, err
	}
	req.Host = u.host
	req.Header.Set("User-Agent", userAgent)
	req.Header.Set("Accept", "application/json, text/plain, */*")
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	if token, ok := u.state["token"].(string); ok { // logged in: as the frontend does
		req.Header.Set("Authorization", "Bearer "+token)
		req.AddCookie(&http.Cookie{Name: "token", Value: token})
	}
	if etag, ok := u.etags[path]; ok && r.Method == http.MethodGet {
		req.Header.Set("If-None-Match", etag)
	}

	resp, err := u.client.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()

	if etag := resp.Header.Get("ETag"); etag != "" && r.Method == http.MethodGet && resp.StatusCode == http.StatusOK {
		u.etags[path] = etag
	}
	if len(r.Save) == 0 {
		// Read to the end even when we don't need it: only then can the
		// connection carry the next request.
		_, err = io.Copy(io.Discard, resp.Body)
		return resp.StatusCode, err
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return resp.StatusCode, err
	}
	return resp.StatusCode, u.save(r.Save, data)
}

// save copies values out of a JSON response into the user's state. Decoding
// starts at the first '{', because some answers have a prefix: socket.io
// sends `0{"sid":...}`.
func (u *user) save(fields map[string]string, data []byte) error {
	start := bytes.IndexByte(data, '{')
	if start < 0 {
		return fmt.Errorf("save: the response has no JSON object")
	}
	var doc any
	if err := json.Unmarshal(data[start:], &doc); err != nil {
		return fmt.Errorf("save: %w", err)
	}
	for name, path := range fields {
		v, err := lookup(doc, path)
		if err != nil {
			return fmt.Errorf("save %s: %w", name, err)
		}
		u.state[name] = v
	}
	return nil
}
