package server

import (
	"crypto/ecdsa"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"net/http"
	"sync"
	"time"

	"github.com/genie-ru/dbsc/clock"
	"github.com/genie-ru/dbsc/protocol/proof"
)

func randomToken(bits int) (string, error) {
	b := make([]byte, bits/8)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// Purpose separates registration challenges (bound to a user) from refresh
// challenges (bound to a session).
type Purpose int

const (
	PurposeRegistration Purpose = iota
	PurposeRefresh
)

var (
	ErrUnknownChallenge = errors.New("challenge: unknown")
	ErrExpired          = errors.New("challenge: expired")
	ErrUsed             = errors.New("challenge: used")
	ErrSubjectMismatch  = errors.New("challenge: subject mismatch")
)

type challengeRec struct {
	purpose  Purpose
	subject  string
	issuedAt time.Time
	used     bool
}

// Challenges issues challenges and consumes them atomically (rule R2, R3).
type Challenges struct {
	mu    sync.Mutex
	m     map[string]*challengeRec
	clock clock.Clock
	ttl   time.Duration
	bits  int
}

// NewChallenges returns a store whose challenges have bits random bits and live for ttl (Δc).
func NewChallenges(c clock.Clock, ttl time.Duration, bits int) *Challenges {
	return &Challenges{m: map[string]*challengeRec{}, clock: c, ttl: ttl, bits: bits}
}

// Issue records a fresh challenge for subject.
func (cs *Challenges) Issue(p Purpose, subject string) (string, error) {
	c, err := randomToken(cs.bits)
	if err != nil {
		return "", err
	}
	cs.mu.Lock()
	defer cs.mu.Unlock()
	cs.m[c] = &challengeRec{purpose: p, subject: subject, issuedAt: cs.clock.Now()}
	return c, nil
}

// Consume checks that c exists, has purpose p and subject, is unused and at
// most Δc old, and marks it used, all under one lock. A failed attempt does not
// burn the challenge.
func (cs *Challenges) Consume(c string, p Purpose, subject string) error {
	cs.mu.Lock()
	defer cs.mu.Unlock()
	r, err := cs.check(c, p)
	if err != nil {
		return err
	}
	if r.subject != subject {
		return ErrSubjectMismatch
	}
	r.used = true
	return nil
}

// Take consumes c like Consume but returns its subject instead of checking it.
// Registration uses it, since the request names no user.
func (cs *Challenges) Take(c string, p Purpose) (string, error) {
	cs.mu.Lock()
	defer cs.mu.Unlock()
	r, err := cs.check(c, p)
	if err != nil {
		return "", err
	}
	r.used = true
	return r.subject, nil
}

func (cs *Challenges) check(c string, p Purpose) (*challengeRec, error) {
	r, ok := cs.m[c]
	switch {
	case !ok:
		return nil, ErrUnknownChallenge
	case r.purpose != p:
		return nil, ErrSubjectMismatch
	case r.used:
		return nil, ErrUsed
	case cs.clock.Now().Sub(r.issuedAt) > cs.ttl:
		return nil, ErrExpired
	}
	return r, nil
}

// RevokeSubject drops the unused challenges of subject.
func (cs *Challenges) RevokeSubject(p Purpose, subject string) {
	cs.mu.Lock()
	defer cs.mu.Unlock()
	for c, r := range cs.m {
		if r.purpose == p && r.subject == subject && !r.used {
			delete(cs.m, c)
		}
	}
}

// SessionState is the server-side lifecycle state of a session.
type SessionState int

const (
	Active SessionState = iota
	Terminated
)

// Session is a registered DBSC session. Alg and PublicKey never change after creation.
type Session struct {
	ID        string
	UserID    string
	Alg       proof.Alg
	PublicKey *ecdsa.PublicKey
	State     SessionState
}

// Sessions maps session ids to sessions.
type Sessions struct {
	mu sync.RWMutex
	m  map[string]Session
}

// NewSessions returns an empty store.
func NewSessions() *Sessions { return &Sessions{m: map[string]Session{}} }

// Create stores a new session with a random 128-bit id.
func (ss *Sessions) Create(userID string, alg proof.Alg, pub *ecdsa.PublicKey) (Session, error) {
	id, err := randomToken(128)
	if err != nil {
		return Session{}, err
	}
	s := Session{ID: id, UserID: userID, Alg: alg, PublicKey: pub, State: Active}
	ss.mu.Lock()
	defer ss.mu.Unlock()
	ss.m[id] = s
	return s, nil
}

// Get returns the session with id.
func (ss *Sessions) Get(id string) (Session, bool) {
	ss.mu.RLock()
	defer ss.mu.RUnlock()
	s, ok := ss.m[id]
	return s, ok
}

// Terminate marks the session terminated.
func (ss *Sessions) Terminate(id string) {
	ss.mu.Lock()
	defer ss.mu.Unlock()
	if s, ok := ss.m[id]; ok {
		s.State = Terminated
		ss.m[id] = s
	}
}

var (
	ErrUnknownCookie = errors.New("cookie: unknown")
	ErrCookieExpired = errors.New("cookie: expired")
)

type cookieRec struct {
	sid      string
	issuedAt time.Time
}

// Cookies issues short-lived cookies and judges their age on the server
// (assumption A4, rule R4). Tokens are random, so forgery is impossible.
type Cookies struct {
	mu    sync.Mutex
	m     map[string]cookieRec
	clock clock.Clock
	ttl   time.Duration
	name  string
}

// NewCookies returns a store whose cookies live for ttl (T).
func NewCookies(c clock.Clock, ttl time.Duration, name string) *Cookies {
	return &Cookies{m: map[string]cookieRec{}, clock: c, ttl: ttl, name: name}
}

// Issue creates a 256-bit cookie for sid. Max-Age is advisory only.
func (cs *Cookies) Issue(sid string) (*http.Cookie, error) {
	tok, err := randomToken(256)
	if err != nil {
		return nil, err
	}
	cs.mu.Lock()
	cs.m[tok] = cookieRec{sid: sid, issuedAt: cs.clock.Now()}
	cs.mu.Unlock()
	return &http.Cookie{
		Name: cs.name, Value: tok, Path: "/",
		MaxAge: int(cs.ttl / time.Second), Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode,
	}, nil
}

// Lookup returns the session of a cookie issued at most T ago.
func (cs *Cookies) Lookup(token string) (string, error) {
	cs.mu.Lock()
	defer cs.mu.Unlock()
	r, ok := cs.m[token]
	if !ok {
		return "", ErrUnknownCookie
	}
	if cs.clock.Now().Sub(r.issuedAt) > cs.ttl {
		return "", ErrCookieExpired
	}
	return r.sid, nil
}

// RevokeSession drops every cookie of sid.
func (cs *Cookies) RevokeSession(sid string) {
	cs.mu.Lock()
	defer cs.mu.Unlock()
	for tok, r := range cs.m {
		if r.sid == sid {
			delete(cs.m, tok)
		}
	}
}
