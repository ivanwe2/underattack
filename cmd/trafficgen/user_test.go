package main

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// seen is what the fake server received in one request.
type seen struct {
	path, auth, cookie, ifNoneMatch, contentType, body string
}

// fakeShop answers like Juice Shop does for the few paths the test uses, and
// sends what it received on the channel.
func fakeShop(reqs chan<- seen) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		s := seen{path: r.URL.RequestURI(), auth: r.Header.Get("Authorization"),
			ifNoneMatch: r.Header.Get("If-None-Match"), contentType: r.Header.Get("Content-Type"), body: string(body)}
		if c, err := r.Cookie("token"); err == nil {
			s.cookie = c.Value
		}
		reqs <- s
		switch {
		case r.Host != "juice-shop.test":
			http.NotFound(w, r)
		case r.URL.Path == "/rest/user/login":
			fmt.Fprint(w, `{"authentication":{"token":"tok-1","bid":6}}`)
		case r.URL.Path == "/socket.io/":
			fmt.Fprint(w, `0{"sid":"abc"}`)
		case r.URL.Path == "/rest/products/search":
			http.Error(w, "SQLITE_ERROR", http.StatusInternalServerError)
		case r.Header.Get("If-None-Match") == `W/"v1"`:
			w.WriteHeader(http.StatusNotModified)
		default:
			w.Header().Set("ETag", `W/"v1"`)
			fmt.Fprint(w, "ok")
		}
	}
}

func TestSend(t *testing.T) {
	reqs := make(chan seen, 1)
	srv := httptest.NewServer(fakeShop(reqs))
	defer srv.Close()
	u := newUser(0, config{target: srv.URL + "/", host: "juice-shop.test"})
	u.state["email"] = "a@b.c"

	// call sends one request, which must succeed with the wanted status, and
	// returns what the server saw.
	call := func(r request, wantStatus int) seen {
		t.Helper()
		status, err := u.send(t.Context(), r, u.state)
		if err != nil {
			t.Fatalf("%s %s: %v", r.Method, r.Path, err)
		}
		if status != wantStatus {
			t.Fatalf("%s %s: status %d, want %d", r.Method, r.Path, status, wantStatus)
		}
		return <-reqs
	}

	image := request{Method: "GET", Path: "/assets/logo.png"}
	if s := call(image, 200); s.ifNoneMatch != "" || s.auth != "" {
		t.Errorf("first visit sent If-None-Match %q, Authorization %q", s.ifNoneMatch, s.auth)
	}
	if s := call(image, 304); s.ifNoneMatch != `W/"v1"` {
		t.Errorf("second visit sent If-None-Match %q", s.ifNoneMatch)
	}

	login := request{Method: "POST", Path: "/rest/user/login", Body: `{"email":{email}}`,
		Save: map[string]string{"token": "authentication.token", "bid": "authentication.bid"}}
	if s := call(login, 200); s.body != `{"email":"a@b.c"}` || s.contentType != "application/json" {
		t.Errorf("login sent body %q with Content-Type %q", s.body, s.contentType)
	}
	if u.state["token"] != "tok-1" || u.state["bid"] != 6.0 {
		t.Fatalf("after login: token %v, bid %v", u.state["token"], u.state["bid"])
	}

	s := call(request{Method: "GET", Path: "/rest/basket/{bid}"}, 200)
	if s.path != "/rest/basket/6" || s.auth != "Bearer tok-1" || s.cookie != "tok-1" {
		t.Errorf("logged in: path %q, Authorization %q, token cookie %q", s.path, s.auth, s.cookie)
	}

	call(request{Method: "GET", Path: "/socket.io/?t={email}", Save: map[string]string{"sid": "sid"}}, 200)
	if u.state["sid"] != "abc" {
		t.Errorf("sid behind a prefix: got %v", u.state["sid"])
	}

	call(request{Method: "GET", Path: "/rest/products/search?q={email}"}, 500) // a status, not an error

	bad := request{Method: "POST", Path: "/rest/user/login", Save: map[string]string{"x": "authentication.nope"}}
	if _, err := u.send(t.Context(), bad, u.state); err == nil || !strings.Contains(err.Error(), `no field "nope"`) {
		t.Errorf("saving a missing field: got error %v", err)
	}
	<-reqs
}

func TestSendWrongHost(t *testing.T) {
	reqs := make(chan seen, 1)
	srv := httptest.NewServer(fakeShop(reqs))
	defer srv.Close()
	u := newUser(0, config{target: srv.URL, host: "other.test"})
	status, err := u.send(t.Context(), request{Method: "GET", Path: "/"}, nil)
	<-reqs
	if err != nil || status != http.StatusNotFound {
		t.Errorf("wrong Host: status %d, error %v; want 404, nil", status, err)
	}
}
