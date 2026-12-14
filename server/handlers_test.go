package server

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json/v2"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/genie-ru/dbsc/clock"
	"github.com/genie-ru/dbsc/protocol/headers"
	"github.com/genie-ru/dbsc/protocol/instructions"
	"github.com/genie-ru/dbsc/protocol/proof"
)

type signer struct{ priv *ecdsa.PrivateKey }

func newSigner(t *testing.T) signer {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return signer{k}
}
func (s signer) Alg() proof.Alg { return proof.ES256 }
func (s signer) PublicJWK() proof.JWK {
	j, _ := proof.JWKFromPublicKey(&s.priv.PublicKey)
	return j
}
func (s signer) Sign(in []byte) ([]byte, error) { return proof.SignES256(s.priv, in) }

type harness struct {
	t     *testing.T
	srv   *Server
	clock *clock.Fake
	logs  *bytes.Buffer
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	logs := &bytes.Buffer{}
	clk := clock.NewFake(t0)
	srv, err := New(Config{
		Clock:  clk,
		Users:  map[string]string{"alice": "pw-alice", "mallory": "pw-mallory"},
		Logger: slog.New(slog.NewJSONHandler(logs, nil)),
	})
	if err != nil {
		t.Fatal(err)
	}
	return &harness{t: t, srv: srv, clock: clk, logs: logs}
}

func (h *harness) do(method, path string, hdr http.Header, body string) *http.Response {
	h.t.Helper()
	req := httptest.NewRequest(method, "https://example.com"+path, strings.NewReader(body))
	for k, vs := range hdr {
		for _, v := range vs {
			req.Header.Add(k, v)
		}
	}
	if body != "" {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	rec := httptest.NewRecorder()
	h.srv.ServeHTTP(rec, req)
	return rec.Result()
}

func (h *harness) login(user, pw string) string {
	h.t.Helper()
	resp := h.do("POST", "/login", nil, url.Values{"user": {user}, "password": {pw}}.Encode())
	if resp.StatusCode != 200 {
		h.t.Fatalf("login status %d", resp.StatusCode)
	}
	e := headers.ParseRegistration(resp.Header.Values(headers.Registration))
	if len(e) != 1 || e[0].Path != "/dbsc/register" || e[0].Challenge == "" || e[0].Algs[0] != "ES256" {
		h.t.Fatalf("registration header = %+v", e)
	}
	return e[0].Challenge
}

func sfString(t *testing.T, v string) string {
	t.Helper()
	s, err := headers.FormatString(v)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func (h *harness) register(s signer, c0 string) (*http.Response, string) {
	h.t.Helper()
	tok, err := proof.Create(s, proof.Claims{JTI: c0}, true)
	if err != nil {
		h.t.Fatal(err)
	}
	resp := h.do("POST", "/dbsc/register", http.Header{headers.Response: {sfString(h.t, tok)}}, "")
	if resp.StatusCode != 200 {
		return resp, ""
	}
	in, err := instructions.Parse(readAll(h.t, resp), mustParse("https://example.com/dbsc/register"))
	if err != nil {
		h.t.Fatal(err)
	}
	return resp, in.SessionIdentifier
}

func readAll(t *testing.T, r *http.Response) []byte {
	t.Helper()
	var b bytes.Buffer
	if _, err := b.ReadFrom(r.Body); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func mustParse(s string) *url.URL { u, _ := url.Parse(s); return u }

func cookieOf(resp *http.Response) *http.Cookie {
	for _, c := range resp.Cookies() {
		if c.Name == "auth_cookie" {
			return c
		}
	}
	return nil
}

func withCookie(c *http.Cookie) http.Header { return http.Header{"Cookie": {c.Name + "=" + c.Value}} }

func TestLoginRejectsBadPassword(t *testing.T) {
	h := newHarness(t)
	resp := h.do("POST", "/login", nil, url.Values{"user": {"alice"}, "password": {"no"}}.Encode())
	if resp.StatusCode != 401 || resp.Header.Get(headers.Registration) != "" {
		t.Fatalf("status %d, registration %q", resp.StatusCode, resp.Header.Get(headers.Registration))
	}
}

func TestRegisterAndAccess(t *testing.T) {
	h := newHarness(t)
	s := newSigner(t)
	resp, sid := h.register(s, h.login("alice", "pw-alice"))
	if sid == "" {
		t.Fatalf("register status %d", resp.StatusCode)
	}
	if resp.Header.Get("Cache-Control") != "no-store" {
		t.Error("register response lacks Cache-Control: no-store")
	}
	c := cookieOf(resp)
	if c == nil || !c.Secure || !c.HttpOnly {
		t.Fatalf("cookie = %+v", c)
	}
	if r := h.do("GET", "/api/me", withCookie(c), ""); r.StatusCode != 200 {
		t.Fatalf("access status %d", r.StatusCode)
	}
	if r := h.do("GET", "/api/me", nil, ""); r.StatusCode != 401 {
		t.Fatalf("access without cookie status %d", r.StatusCode)
	}
	h.clock.Advance(10*time.Minute + time.Second)
	if r := h.do("GET", "/api/me", withCookie(c), ""); r.StatusCode != 401 {
		t.Fatalf("expired cookie status %d", r.StatusCode)
	}
}

func TestRegisterRejects(t *testing.T) {
	h := newHarness(t)
	s := newSigner(t)
	c0 := h.login("alice", "pw-alice")
	t.Run("no proof", func(t *testing.T) {
		if r := h.do("POST", "/dbsc/register", nil, ""); r.StatusCode != 400 {
			t.Fatalf("status %d", r.StatusCode)
		}
	})
	t.Run("unknown challenge", func(t *testing.T) {
		if r, sid := h.register(s, "made-up"); sid != "" || r.StatusCode != 403 {
			t.Fatalf("status %d", r.StatusCode)
		}
	})
	t.Run("expired challenge", func(t *testing.T) {
		c := h.login("alice", "pw-alice")
		h.clock.Advance(2*time.Minute + time.Second)
		if r, sid := h.register(s, c); sid != "" || r.StatusCode != 403 {
			t.Fatalf("status %d", r.StatusCode)
		}
	})
	t.Run("reused challenge", func(t *testing.T) {
		c := h.login("alice", "pw-alice")
		if _, sid := h.register(s, c); sid == "" {
			t.Fatal("first registration failed")
		}
		if r, sid := h.register(newSigner(t), c); sid != "" || r.StatusCode != 403 {
			t.Fatalf("second registration status %d", r.StatusCode)
		}
	})
	_ = c0
}

// refreshOnce performs the 403 → signed retry dance and returns the final response.
func (h *harness) refreshOnce(s signer, sid string) *http.Response {
	h.t.Helper()
	hdr := http.Header{headers.SessionID: {sfString(h.t, sid)}}
	r := h.do("POST", "/dbsc/refresh", hdr, "")
	if r.StatusCode != 403 {
		return r
	}
	ch := headers.ParseChallenges(r.Header.Values(headers.Challenge))
	if len(ch) != 1 || ch[0].SessionID != sid {
		h.t.Fatalf("challenge header = %+v", ch)
	}
	tok, _ := proof.Create(s, proof.Claims{JTI: ch[0].Challenge}, false)
	hdr.Set(headers.Response, sfString(h.t, tok))
	return h.do("POST", "/dbsc/refresh", hdr, "")
}

func TestRefresh(t *testing.T) {
	h := newHarness(t)
	s := newSigner(t)
	_, sid := h.register(s, h.login("alice", "pw-alice"))
	h.clock.Advance(11 * time.Minute)
	r := h.refreshOnce(s, sid)
	if r.StatusCode != 200 || cookieOf(r) == nil || r.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("refresh status %d", r.StatusCode)
	}
	if a := h.do("GET", "/api/me", withCookie(cookieOf(r)), ""); a.StatusCode != 200 {
		t.Fatalf("access after refresh %d", a.StatusCode)
	}
	t.Run("wrong key gets 403 and no cookie", func(t *testing.T) {
		r := h.refreshOnce(newSigner(t), sid)
		if r.StatusCode != 403 || cookieOf(r) != nil || r.Header.Get(headers.Challenge) == "" {
			t.Fatalf("status %d cookie %v", r.StatusCode, cookieOf(r))
		}
	})
	t.Run("unknown session", func(t *testing.T) {
		r := h.do("POST", "/dbsc/refresh", http.Header{headers.SessionID: {sfString(t, "nope")}}, "")
		if r.StatusCode != 401 {
			t.Fatalf("status %d", r.StatusCode)
		}
	})
	t.Run("missing session id", func(t *testing.T) {
		if r := h.do("POST", "/dbsc/refresh", nil, ""); r.StatusCode != 400 {
			t.Fatalf("status %d", r.StatusCode)
		}
	})
}

func TestLogoutTerminates(t *testing.T) {
	h := newHarness(t)
	s := newSigner(t)
	resp, sid := h.register(s, h.login("alice", "pw-alice"))
	c := cookieOf(resp)
	if r := h.do("POST", "/logout", withCookie(c), ""); r.StatusCode != 204 {
		t.Fatalf("logout status %d", r.StatusCode)
	}
	if r := h.do("GET", "/api/me", withCookie(c), ""); r.StatusCode != 401 {
		t.Fatalf("cookie still valid after logout: %d", r.StatusCode)
	}
	r := h.refreshOnce(s, sid)
	var in instructions.Instructions
	if err := json.Unmarshal(readAll(t, r), &in); err != nil || r.StatusCode != 200 || in.Continues() {
		t.Fatalf("refresh after logout: status %d body %+v err %v", r.StatusCode, in, err)
	}
}

func TestLogsHoldNoSecrets(t *testing.T) {
	h := newHarness(t)
	s := newSigner(t)
	c0 := h.login("alice", "pw-alice")
	resp, sid := h.register(s, c0)
	c := cookieOf(resp)
	h.clock.Advance(11 * time.Minute)
	r := h.refreshOnce(s, sid)
	logs := h.logs.String()
	for _, secret := range []string{c.Value, cookieOf(r).Value, c0, sid, "pw-alice"} {
		if strings.Contains(logs, secret) {
			t.Fatalf("log contains a secret %q", secret)
		}
	}
	for _, ev := range []string{`"event":"register"`, `"event":"challenge_issued"`, `"event":"refresh_ok"`} {
		if !strings.Contains(logs, ev) {
			t.Errorf("log lacks %s", ev)
		}
	}
}
