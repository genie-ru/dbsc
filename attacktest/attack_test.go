// Package attacktest checks, end to end over TLS, that the attacks listed in
// the DBSC notes ("what breaks when an assumption fails") fail against this
// implementation, while a legitimate client keeps working (requirement 10).
package attacktest

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/genie-ru/dbsc/client"
	"github.com/genie-ru/dbsc/clock"
	"github.com/genie-ru/dbsc/protocol/headers"
	"github.com/genie-ru/dbsc/protocol/instructions"
	"github.com/genie-ru/dbsc/protocol/proof"
	"github.com/genie-ru/dbsc/protocol/scope"
	"github.com/genie-ru/dbsc/server"
)

const (
	T      = 10 * time.Minute // cookie lifetime
	deltaC = 2 * time.Minute  // challenge lifetime
)

type env struct {
	t      *testing.T
	ts     *httptest.Server
	clock  *clock.Fake
	logs   *syncBuffer
	victim *client.Client

	refreshCookies atomic.Int32 // refresh responses that set a cookie
	mu             sync.Mutex
	proofs         []string // Secure-Session-Response values of successful refreshes
}

type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}
func (s *syncBuffer) String() string { s.mu.Lock(); defer s.mu.Unlock(); return s.b.String() }

func newEnv(t *testing.T) *env {
	t.Helper()
	e := &env{t: t, clock: clock.NewFake(time.Date(2026, 12, 15, 0, 0, 0, 0, time.UTC)), logs: &syncBuffer{}}
	srv, err := server.New(server.Config{
		Clock: e.clock, CookieTTL: T, ChallengeTTL: deltaC,
		Users:  map[string]string{"alice": "pw-alice", "mallory": "pw-mallory"},
		Logger: slog.New(slog.NewJSONHandler(e.logs, nil)),
	})
	if err != nil {
		t.Fatal(err)
	}
	e.ts = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/dbsc/refresh" {
			srv.ServeHTTP(w, r)
			return
		}
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, r)
		if rec.Code == 200 && rec.Header().Get("Set-Cookie") != "" {
			e.refreshCookies.Add(1)
			e.mu.Lock()
			e.proofs = append(e.proofs, r.Header.Get(headers.Response))
			e.mu.Unlock()
		}
		for k, v := range rec.Header() {
			w.Header()[k] = v
		}
		w.WriteHeader(rec.Code)
		_, _ = w.Write(rec.Body.Bytes())
	}))
	t.Cleanup(e.ts.Close)
	e.victim = client.New(client.Options{Base: e.ts.Client().Transport, Clock: e.clock})
	e.victimLogin()
	return e
}

func (e *env) u(p string) string { return e.ts.URL + p }

func (e *env) victimLogin() {
	e.t.Helper()
	resp, err := e.victim.HTTP().PostForm(e.u("/login"), url.Values{"user": {"alice"}, "password": {"pw-alice"}})
	if err != nil {
		e.t.Fatal(err)
	}
	resp.Body.Close()
	if len(e.victim.Manager.Sessions()) != 1 {
		e.t.Fatal("victim did not register")
	}
}

func (e *env) victimSession() scope.Session { return e.victim.Manager.Sessions()[0] }

func (e *env) victimCookie() *http.Cookie {
	e.t.Helper()
	u, _ := url.Parse(e.ts.URL)
	for _, c := range e.victim.Jar.Cookies(u) {
		if c.Name == "auth_cookie" {
			return c
		}
	}
	e.t.Fatal("victim has no cookie")
	return nil
}

// victimWorks is requirement 10.8: the legitimate client still gets in.
func (e *env) victimWorks() {
	e.t.Helper()
	resp, err := e.victim.HTTP().Get(e.u("/api/me"))
	if err != nil {
		e.t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 200 {
		e.t.Fatalf("legitimate client got %d", resp.StatusCode)
	}
}

type result struct {
	code      int
	header    http.Header
	setCookie bool
	body      []byte
}

// raw sends a request from the attacker's own machine: no jar, no DBSC logic.
func (e *env) raw(method, path string, hdr map[string]string) result {
	e.t.Helper()
	req, _ := http.NewRequest(method, e.u(path), nil)
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := e.ts.Client().Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return result{code: resp.StatusCode, header: resp.Header, setCookie: len(resp.Cookies()) > 0, body: b}
}

func sf(t *testing.T, v string) string {
	t.Helper()
	s, err := headers.FormatString(v)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// challengeFor asks the server for a refresh challenge, as anyone holding the sid can.
func (e *env) challengeFor(sid string) string {
	e.t.Helper()
	r := e.raw("POST", "/dbsc/refresh", map[string]string{headers.SessionID: sf(e.t, sid)})
	ch := headers.ParseChallenges(r.header.Values(headers.Challenge))
	if r.code != 403 || len(ch) != 1 {
		e.t.Fatalf("no challenge: status %d", r.code)
	}
	return ch[0].Challenge
}

func (e *env) refreshWith(sid, token string) result {
	e.t.Helper()
	return e.raw("POST", "/dbsc/refresh", map[string]string{headers.SessionID: sf(e.t, sid), headers.Response: sf(e.t, token)})
}

// attackerKey is a key the attacker controls on their own machine.
type attackerKey struct{ priv *ecdsa.PrivateKey }

func newAttackerKey(t *testing.T) attackerKey {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return attackerKey{k}
}
func (a attackerKey) Alg() proof.Alg { return proof.ES256 }
func (a attackerKey) PublicJWK() proof.JWK {
	j, _ := proof.JWKFromPublicKey(&a.priv.PublicKey)
	return j
}
func (a attackerKey) Sign(in []byte) ([]byte, error) { return proof.SignES256(a.priv, in) }

func mustFail(t *testing.T, r result, what string) {
	t.Helper()
	if r.code == 200 || r.setCookie {
		t.Fatalf("%s succeeded: status %d, set-cookie %v", what, r.code, r.setCookie)
	}
}

// 6.1 / 10.8: the legitimate path, including a transparent refresh and many
// concurrent requests sharing one refresh.
func TestLegitimateClient(t *testing.T) {
	e := newEnv(t)
	e.victimWorks()
	e.clock.Advance(T + time.Second)
	e.victimWorks()
	if n := e.refreshCookies.Load(); n != 1 {
		t.Fatalf("%d refreshes, want 1", n)
	}

	e.clock.Advance(T + time.Second)
	var wg sync.WaitGroup
	var bad atomic.Int32
	for range 50 {
		wg.Go(func() {
			resp, err := e.victim.HTTP().Get(e.u("/api/me"))
			if err != nil || resp.StatusCode != 200 {
				bad.Add(1)
			}
			if resp != nil {
				resp.Body.Close()
			}
		})
	}
	wg.Wait()
	if bad.Load() != 0 {
		t.Fatalf("%d of 50 concurrent requests failed", bad.Load())
	}
	if n := e.refreshCookies.Load(); n != 2 {
		t.Fatalf("concurrent requests caused %d refreshes in total, want 2", n)
	}
}

// 10.1: a stolen cookie works only until T, even if the attacker ignores Max-Age.
func TestStolenCookieExpiresAtT(t *testing.T) {
	e := newEnv(t)
	c := e.victimCookie()
	steal := map[string]string{"Cookie": c.Name + "=" + c.Value}
	if r := e.raw("GET", "/api/me", steal); r.code != 200 {
		t.Fatalf("stolen cookie within T should work (that is the bounded window), got %d", r.code)
	}
	e.clock.Advance(T + time.Second)
	mustFail(t, e.raw("GET", "/api/me", steal), "stolen cookie after T")
	e.victimWorks()
}

// 10.2: the stolen session id is useless without the key.
func TestStolenSessionIDWithoutKey(t *testing.T) {
	e := newEnv(t)
	sid := e.victimSession().ID
	mustFail(t, e.raw("POST", "/dbsc/refresh", map[string]string{headers.SessionID: sf(t, sid)}), "refresh with sid only")
	c := e.challengeFor(sid)
	forged, _ := proof.Create(newAttackerKey(t), proof.Claims{JTI: c}, false)
	mustFail(t, e.refreshWith(sid, forged), "refresh signed with the attacker's key")
	e.clock.Advance(T + time.Second)
	e.victimWorks()
}

// 10.3: a captured refresh proof cannot be replayed.
func TestReplayedProof(t *testing.T) {
	e := newEnv(t)
	e.clock.Advance(T + time.Second)
	e.victimWorks() // performs a refresh we capture
	e.mu.Lock()
	captured := e.proofs[0]
	e.mu.Unlock()
	sid := e.victimSession().ID
	r := e.raw("POST", "/dbsc/refresh", map[string]string{headers.SessionID: sf(t, sid), headers.Response: captured})
	mustFail(t, r, "replayed refresh proof")
	e.clock.Advance(T + time.Second)
	e.victimWorks()
}

// 10.4 / 演習 4: the attacker's own challenge and key cannot refresh the victim's session.
func TestCrossSessionSubstitution(t *testing.T) {
	e := newEnv(t)
	// The attacker registers an honest session of their own.
	req, _ := http.NewRequest("POST", e.u("/login"), strings.NewReader(url.Values{"user": {"mallory"}, "password": {"pw-mallory"}}.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := e.ts.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	c0 := headers.ParseRegistration(resp.Header.Values(headers.Registration))[0].Challenge
	key := newAttackerKey(t)
	regTok, _ := proof.Create(key, proof.Claims{JTI: c0}, true)
	reg := e.raw("POST", "/dbsc/register", map[string]string{headers.Response: sf(t, regTok)})
	if reg.code != 200 {
		t.Fatalf("attacker registration status %d", reg.code)
	}
	in, err := instructions.Parse(reg.body, mustURL(e.u("/dbsc/register")))
	if err != nil {
		t.Fatal(err)
	}
	sidA, sidV := in.SessionIdentifier, e.victimSession().ID

	cA := e.challengeFor(sidA)
	tok, _ := proof.Create(key, proof.Claims{JTI: cA}, false)
	mustFail(t, e.refreshWith(sidV, tok), "own challenge and key against the victim's sid")
	// Control: the same proof is valid for the attacker's own session.
	if r := e.refreshWith(sidA, tok); r.code != 200 {
		t.Fatalf("control refresh of the attacker's own session got %d", r.code)
	}
	e.clock.Advance(T + time.Second)
	e.victimWorks()
}

func mustURL(s string) *url.URL { u, _ := url.Parse(s); return u }

// 10.5: algorithm substitution and none are refused at refresh and registration.
func TestAlgorithmSubstitution(t *testing.T) {
	e := newEnv(t)
	sid := e.victimSession().ID
	b64 := base64.RawURLEncoding
	craft := func(alg, jti, sig string) string {
		h := b64.EncodeToString([]byte(`{"alg":"` + alg + `","typ":"dbsc+jwt"}`))
		p := b64.EncodeToString([]byte(`{"jti":"` + jti + `"}`))
		return h + "." + p + "." + sig
	}
	mustFail(t, e.refreshWith(sid, craft("none", e.challengeFor(sid), "")), "alg none refresh")
	mustFail(t, e.refreshWith(sid, craft("HS256", e.challengeFor(sid), "AAAA")), "alg HS256 refresh")

	// With malware's help the attacker gets a real ES256 signature, then relabels it.
	c := e.challengeFor(sid)
	s := e.victimSession()
	good, err := e.victim.Manager.SignChallenge(s.Domain, s.ID, c)
	if err != nil {
		t.Fatal(err)
	}
	parts := strings.Split(good, ".")
	relabelled := b64.EncodeToString([]byte(`{"alg":"ES384","typ":"dbsc+jwt"}`)) + "." + parts[1] + "." + parts[2]
	mustFail(t, e.refreshWith(sid, relabelled), "alg relabelled to ES384")

	noneReg := b64.EncodeToString([]byte(`{"alg":"none","typ":"dbsc+jwt"}`)) + "." + b64.EncodeToString([]byte(`{"jti":"x"}`)) + "."
	mustFail(t, e.raw("POST", "/dbsc/register", map[string]string{headers.Response: sf(t, noneReg)}), "alg none registration")
	e.clock.Advance(T + time.Second)
	e.victimWorks()
}

// 10.6: a stolen cookie cannot register a new key.
func TestRegisterWithStolenCookie(t *testing.T) {
	e := newEnv(t)
	c := e.victimCookie()
	steal := c.Name + "=" + c.Value
	mustFail(t, e.raw("POST", "/dbsc/register", map[string]string{"Cookie": steal}), "registration with only a cookie")
	tok, _ := proof.Create(newAttackerKey(t), proof.Claims{JTI: "guessed"}, true)
	mustFail(t, e.raw("POST", "/dbsc/register", map[string]string{"Cookie": steal, headers.Response: sf(t, tok)}), "registration with a cookie and an unissued challenge")
	e.clock.Advance(T + time.Second)
	e.victimWorks()
}

// 10.7: challenges signed during the compromise stop working after Δc.
func TestPreSignedChallengeExpires(t *testing.T) {
	e := newEnv(t)
	s := e.victimSession()
	// During the compromise, malware has the key sign two fresh challenges.
	c1, c2 := e.challengeFor(s.ID), e.challengeFor(s.ID)
	p1, _ := e.victim.Manager.SignChallenge(s.Domain, s.ID, c1)
	p2, _ := e.victim.Manager.SignChallenge(s.Domain, s.ID, c2)
	// The compromise ends. Within Δc a pre-signed proof still works: the Δc term of t_b+Δc+T.
	e.clock.Advance(deltaC)
	if r := e.refreshWith(s.ID, p1); r.code != 200 {
		t.Fatalf("pre-signed proof within Δc should work (bounded window), got %d", r.code)
	}
	e.clock.Advance(time.Second)
	mustFail(t, e.refreshWith(s.ID, p2), "pre-signed proof after Δc")
	e.clock.Advance(T + time.Second)
	e.victimWorks()
}

// 6.3 / 11.4: none of the secrets seen in a full run appear in the server log.
func TestLogsHoldNoSecrets(t *testing.T) {
	e := newEnv(t)
	secrets := []string{e.victimCookie().Value, e.victimSession().ID, "pw-alice"}
	e.clock.Advance(T + time.Second)
	e.victimWorks()
	secrets = append(secrets, e.victimCookie().Value)
	e.mu.Lock()
	secrets = append(secrets, e.proofs...)
	e.mu.Unlock()
	logs := e.logs.String()
	if logs == "" {
		t.Fatal("no logs captured")
	}
	for _, s := range secrets {
		if s != "" && strings.Contains(logs, s) {
			t.Fatalf("log contains a secret: %.12s…", s)
		}
	}
}
