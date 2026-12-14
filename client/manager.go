package client

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"slices"
	"sync"
	"time"

	"github.com/genie-ru/dbsc/clock"
	"github.com/genie-ru/dbsc/protocol/headers"
	"github.com/genie-ru/dbsc/protocol/instructions"
	"github.com/genie-ru/dbsc/protocol/proof"
	"github.com/genie-ru/dbsc/protocol/scope"
)

// sessionLifetime bounds how long a client keeps a session without use.
const sessionLifetime = 30 * 24 * time.Hour

// RefreshResult says what a refresh did to the session.
type RefreshResult int

const (
	Refreshed  RefreshResult = iota
	Terminated               // 4xx other than 403/407/429, or continue:false
	Skipped                  // 5xx, 3xx, 407, 429, network error; session kept
)

type entry struct {
	s         scope.Session
	key       KeyHandle
	challenge string // cached, from Secure-Session-Challenge
}

type call struct {
	done chan struct{}
	res  RefreshResult
	err  error
}

// Manager holds the client's DBSC sessions.
type Manager struct {
	base  http.RoundTripper
	jar   http.CookieJar
	keys  KeyStore
	clock clock.Clock
	log   *slog.Logger

	mu       sync.Mutex
	sessions map[string]*entry
	flight   map[string]*call
}

// Sessions returns a snapshot of the registered sessions.
func (m *Manager) Sessions() []scope.Session {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]scope.Session, 0, len(m.sessions))
	for _, e := range m.sessions {
		out = append(out, e.s)
	}
	return out
}

// HandleResponse processes the DBSC headers of any response: it caches
// challenges and registers sessions offered by Secure-Session-Registration.
func (m *Manager) HandleResponse(ctx context.Context, resp *http.Response) error {
	m.cacheChallenges(resp)
	var errs []error
	for _, e := range headers.ParseRegistration(resp.Header.Values(headers.Registration)) {
		if err := m.register(ctx, resp.Request.URL, e); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func (m *Manager) cacheChallenges(resp *http.Response) {
	domain := scope.RegistrableDomain(resp.Request.URL.Hostname())
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, c := range headers.ParseChallenges(resp.Header.Values(headers.Challenge)) {
		if e, ok := m.sessions[scope.Key(domain, c.SessionID)]; ok {
			e.challenge = c.Challenge
		}
	}
}

func sameSite(a, b *url.URL) bool {
	return a.Scheme == b.Scheme && scope.RegistrableDomain(a.Hostname()) == scope.RegistrableDomain(b.Hostname())
}

// secureURL accepts HTTPS and localhost, as the spec requires of refresh URLs.
func secureURL(u *url.URL) bool {
	if u.Scheme == "https" {
		return true
	}
	h := u.Hostname()
	return u.Scheme == "http" && (h == "localhost" || net.ParseIP(h).IsLoopback())
}

func (m *Manager) register(ctx context.Context, from *url.URL, e headers.RegistrationEntry) error {
	if !slices.Contains(e.Algs, string(proof.ES256)) {
		return nil // nothing we can sign with
	}
	endpoint, err := from.Parse(e.Path)
	if err != nil || !sameSite(endpoint, from) {
		return fmt.Errorf("client: registration endpoint %q rejected", e.Path)
	}
	key, err := m.keys.Generate(proof.ES256)
	if err != nil {
		return err
	}
	tok, err := proof.Create(key, proof.Claims{JTI: e.Challenge, Authorization: e.Authorization}, true)
	if err != nil {
		key.Destroy()
		return err
	}
	req, err := m.dbscRequest(ctx, endpoint, "", tok)
	if err != nil {
		key.Destroy()
		return err
	}
	if e.Authorization != "" {
		req.Header.Set("Authorization", e.Authorization)
	}
	resp, body, err := m.send(req)
	if err != nil {
		key.Destroy()
		return err
	}
	if resp.StatusCode != http.StatusOK {
		key.Destroy()
		return fmt.Errorf("client: registration failed with status %d", resp.StatusCode)
	}
	in, err := instructions.Parse(body, endpoint)
	if err != nil || !in.Continues() {
		key.Destroy()
		return errors.Join(errors.New("client: registration returned no session"), err)
	}
	s, err := m.sessionFrom(in, endpoint)
	if err != nil {
		key.Destroy()
		return err
	}
	m.mu.Lock()
	k := scope.Key(s.Domain, s.ID)
	if old, ok := m.sessions[k]; ok {
		old.key.Destroy()
	}
	m.sessions[k] = &entry{s: s, key: key}
	m.mu.Unlock()
	m.cacheChallenges(resp)
	m.log.Info("dbsc session registered", "domain", s.Domain)
	return nil
}

func (m *Manager) sessionFrom(in instructions.Instructions, endpoint *url.URL) (scope.Session, error) {
	ref, err := url.Parse(in.RefreshURL)
	if err != nil || !secureURL(ref) || !sameSite(ref, endpoint) {
		return scope.Session{}, fmt.Errorf("client: refresh URL %q rejected", in.RefreshURL)
	}
	o, err := url.Parse(in.Scope.Origin)
	if err != nil || !sameSite(o, endpoint) {
		return scope.Session{}, fmt.Errorf("client: scope origin %q rejected", in.Scope.Origin)
	}
	if in.Scope.Site() && o.Hostname() != scope.RegistrableDomain(o.Hostname()) {
		return scope.Session{}, fmt.Errorf("client: include_site needs a registrable-domain origin")
	}
	for _, c := range in.Credentials {
		if _, err := scope.CredentialAttrs(c, endpoint); err != nil {
			return scope.Session{}, fmt.Errorf("client: credential %q rejected: %w", c.Name, err)
		}
	}
	return scope.Session{
		Domain:          scope.RegistrableDomain(endpoint.Hostname()),
		ID:              in.SessionIdentifier,
		RefreshURL:      ref,
		InstructionsURL: endpoint,
		Scope:           *in.Scope,
		Credentials:     in.Credentials,
		Expiry:          m.clock.Now().Add(sessionLifetime),
		Initiators:      in.AllowedRefreshInitiators,
	}, nil
}

// dbscRequest builds a registration or refresh POST. Empty sid or token omit the header.
func (m *Manager) dbscRequest(ctx context.Context, u *url.URL, sid, token string) (*http.Request, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u.String(), nil)
	if err != nil {
		return nil, err
	}
	if sid != "" {
		v, err := headers.FormatString(sid)
		if err != nil {
			return nil, err
		}
		req.Header.Set(headers.SessionID, v)
	}
	if token != "" {
		v, err := headers.FormatString(token)
		if err != nil {
			return nil, err
		}
		req.Header.Set(headers.Response, v)
	}
	return req, nil
}

// send performs a DBSC request directly on the base transport (never deferred,
// 定理 2.9), with the jar's cookies, and stores the response cookies.
func (m *Manager) send(req *http.Request) (*http.Response, []byte, error) {
	for _, c := range m.jar.Cookies(req.URL) {
		req.AddCookie(c)
	}
	resp, err := m.base.RoundTrip(req)
	if err != nil {
		return nil, nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, nil, err
	}
	m.jar.SetCookies(req.URL, resp.Cookies())
	resp.Body = io.NopCloser(bytes.NewReader(body))
	return resp, body, nil
}

// Refresh refreshes one session. Concurrent calls for the same session share
// a single refresh (requirement 8.7).
func (m *Manager) Refresh(ctx context.Context, domain, id string) (RefreshResult, error) {
	k := scope.Key(domain, id)
	m.mu.Lock()
	if c, ok := m.flight[k]; ok {
		m.mu.Unlock()
		<-c.done
		return c.res, c.err
	}
	c := &call{done: make(chan struct{})}
	m.flight[k] = c
	m.mu.Unlock()

	c.res, c.err = m.doRefresh(ctx, k)

	m.mu.Lock()
	delete(m.flight, k)
	m.mu.Unlock()
	close(c.done)
	return c.res, c.err
}

func (m *Manager) doRefresh(ctx context.Context, k string) (RefreshResult, error) {
	// The first 403 usually just delivers a challenge; one more 403 means the
	// challenge was refused, and we stop instead of looping (the spec has no limit).
	for range 2 {
		m.mu.Lock()
		e, ok := m.sessions[k]
		if !ok {
			m.mu.Unlock()
			return Terminated, nil
		}
		s, key, ch := e.s, e.key, e.challenge
		e.challenge = ""
		m.mu.Unlock()

		tok := ""
		if ch != "" {
			var err error
			if tok, err = proof.Create(key, proof.Claims{JTI: ch}, false); err != nil {
				return Skipped, err
			}
		}
		req, err := m.dbscRequest(ctx, s.RefreshURL, s.ID, tok)
		if err != nil {
			return Skipped, err
		}
		resp, body, err := m.send(req)
		if err != nil {
			return Skipped, err
		}
		m.cacheChallenges(resp)
		code := resp.StatusCode
		switch {
		case code == http.StatusForbidden:
			continue
		case code == http.StatusProxyAuthRequired, code == http.StatusTooManyRequests, code >= 300 && code < 400:
			return Skipped, nil
		case code >= 400 && code < 500:
			m.terminate(k)
			return Terminated, nil
		case code >= 500:
			return Skipped, nil
		}
		if len(body) == 0 {
			return Refreshed, nil
		}
		in, err := instructions.Parse(body, s.RefreshURL)
		if err != nil || !in.Continues() || in.SessionIdentifier != s.ID {
			m.terminate(k)
			return Terminated, err
		}
		ns, err := m.sessionFrom(in, s.RefreshURL)
		if err != nil {
			m.terminate(k)
			return Terminated, err
		}
		m.mu.Lock()
		if e, ok := m.sessions[k]; ok {
			e.s = ns
		}
		m.mu.Unlock()
		return Refreshed, nil
	}
	return Skipped, errors.New("client: refresh challenge not accepted")
}

func (m *Manager) terminate(k string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if e, ok := m.sessions[k]; ok {
		e.key.Destroy()
		delete(m.sessions, k)
		m.log.Info("dbsc session terminated", "domain", e.s.Domain)
	}
}

// SignChallenge asks a session's key to sign a refresh proof for challenge.
// Any code running on the device can do this, since the key only refuses to be
// exported (assumption A1); tests use it to model malware.
func (m *Manager) SignChallenge(domain, id, challenge string) (string, error) {
	m.mu.Lock()
	e, ok := m.sessions[scope.Key(domain, id)]
	m.mu.Unlock()
	if !ok {
		return "", errors.New("client: no such session")
	}
	return proof.Create(e.key, proof.Claims{JTI: challenge}, false)
}
