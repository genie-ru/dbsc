package client

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/genie-ru/dbsc/clock"
	"github.com/genie-ru/dbsc/server"
)

var t0 = time.Date(2026, 12, 15, 0, 0, 0, 0, time.UTC)

const cookieTTL = 10 * time.Minute

type env struct {
	t        *testing.T
	ts       *httptest.Server
	clock    *clock.Fake
	c        *Client
	refreshN atomic.Int32 // refresh responses that set a cookie
	fail     atomic.Int32 // status to force on the next refresh (0 = none)
}

func newEnv(t *testing.T) *env {
	t.Helper()
	e := &env{t: t, clock: clock.NewFake(t0)}
	srv, err := server.New(server.Config{Clock: e.clock, CookieTTL: cookieTTL, Users: map[string]string{"alice": "pw"}})
	if err != nil {
		t.Fatal(err)
	}
	e.ts = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/dbsc/refresh" {
			if code := e.fail.Swap(0); code != 0 {
				http.Error(w, "forced", int(code))
				return
			}
			rec := httptest.NewRecorder()
			srv.ServeHTTP(rec, r)
			if rec.Code == 200 && rec.Header().Get("Set-Cookie") != "" {
				e.refreshN.Add(1)
			}
			for k, v := range rec.Header() {
				w.Header()[k] = v
			}
			w.WriteHeader(rec.Code)
			_, _ = w.Write(rec.Body.Bytes())
			return
		}
		srv.ServeHTTP(w, r)
	}))
	t.Cleanup(e.ts.Close)
	e.c = New(Options{Base: e.ts.Client().Transport, Clock: e.clock})
	return e
}

func (e *env) url(p string) string { return e.ts.URL + p }

func (e *env) login() {
	e.t.Helper()
	resp, err := e.c.HTTP().PostForm(e.url("/login"), url.Values{"user": {"alice"}, "password": {"pw"}})
	if err != nil {
		e.t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 200 {
		e.t.Fatalf("login status %d", resp.StatusCode)
	}
	if n := len(e.c.Manager.Sessions()); n != 1 {
		e.t.Fatalf("registered %d sessions, want 1", n)
	}
}

func (e *env) get(ctx context.Context, p string) int {
	e.t.Helper()
	req, _ := http.NewRequestWithContext(ctx, "GET", e.url(p), nil)
	resp, err := e.c.HTTP().Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	resp.Body.Close()
	return resp.StatusCode
}

func TestLoginRegistersAndAccesses(t *testing.T) {
	e := newEnv(t)
	e.login()
	if code := e.get(context.Background(), "/api/me"); code != 200 {
		t.Fatalf("access status %d", code)
	}
	if e.refreshN.Load() != 0 {
		t.Fatal("refreshed although the cookie was fresh")
	}
}

func TestExpiredCookieIsRefreshedTransparently(t *testing.T) {
	e := newEnv(t)
	e.login()
	e.clock.Advance(cookieTTL + time.Second)
	if code := e.get(context.Background(), "/api/me"); code != 200 {
		t.Fatalf("access after expiry status %d", code)
	}
	if n := e.refreshN.Load(); n != 1 {
		t.Fatalf("%d refreshes, want 1", n)
	}
}

func TestServerErrorKeepsSession(t *testing.T) { // 8.6
	e := newEnv(t)
	e.login()
	e.clock.Advance(cookieTTL + time.Second)
	e.fail.Store(500)
	if code := e.get(context.Background(), "/api/me"); code != 401 {
		t.Fatalf("request released without cookie should get 401, got %d", code)
	}
	if len(e.c.Manager.Sessions()) != 1 {
		t.Fatal("session dropped after a 5xx refresh")
	}
	if code := e.get(context.Background(), "/api/me"); code != 200 {
		t.Fatalf("next request should refresh and succeed, got %d", code)
	}
}

func TestClientErrorTerminatesSession(t *testing.T) { // 8.8 step 19
	e := newEnv(t)
	e.login()
	e.clock.Advance(cookieTTL + time.Second)
	e.fail.Store(401)
	_ = e.get(context.Background(), "/api/me")
	if len(e.c.Manager.Sessions()) != 0 {
		t.Fatal("session kept after a 401 refresh")
	}
}

func TestLogoutThenContinueFalse(t *testing.T) { // 6.3
	e := newEnv(t)
	e.login()
	resp, err := e.c.HTTP().Post(e.url("/logout"), "", nil)
	if err != nil || resp.StatusCode != 204 {
		t.Fatalf("logout: %v %v", err, resp)
	}
	resp.Body.Close()
	if code := e.get(context.Background(), "/api/me"); code != 401 {
		t.Fatalf("access after logout status %d", code)
	}
	if len(e.c.Manager.Sessions()) != 0 {
		t.Fatal("client kept the session after continue:false")
	}
}

func TestCrossSiteInitiatorDoesNotRefresh(t *testing.T) { // 8.5
	e := newEnv(t)
	e.login()
	e.clock.Advance(cookieTTL + time.Second)
	attacker, _ := url.Parse("https://attacker.test")
	if code := e.get(WithInitiator(context.Background(), attacker), "/api/me"); code != 401 {
		t.Fatalf("status %d", code)
	}
	if e.refreshN.Load() != 0 {
		t.Fatal("cross-site request triggered a refresh")
	}
}

func TestSecureRefreshURL(t *testing.T) {
	for raw, want := range map[string]bool{
		"https://example.com/r": true,
		"http://localhost/r":    true,
		"http://127.0.0.1:8/r":  true,
		"http://example.com/r":  false,
	} {
		u, _ := url.Parse(raw)
		if got := secureURL(u); got != want {
			t.Errorf("secureURL(%s) = %v", raw, got)
		}
	}
}

func TestJarHonoursFakeClock(t *testing.T) {
	clk := clock.NewFake(t0)
	j := NewJar(clk)
	u, _ := url.Parse("https://example.com/")
	j.SetCookies(u, []*http.Cookie{{Name: "a", Value: "1", MaxAge: 60, Secure: true}})
	if len(j.Cookies(u)) != 1 {
		t.Fatal("cookie missing right after set")
	}
	clk.Advance(time.Minute)
	if got := j.Cookies(u); len(got) != 0 {
		t.Fatalf("expired cookie still returned: %v", got)
	}
}

func TestSignChallengeModelsMalware(t *testing.T) {
	e := newEnv(t)
	e.login()
	s := e.c.Manager.Sessions()[0]
	tok, err := e.c.Manager.SignChallenge(s.Domain, s.ID, "c")
	if err != nil || strings.Count(tok, ".") != 2 {
		t.Fatalf("SignChallenge = %q, %v", tok, err)
	}
}
