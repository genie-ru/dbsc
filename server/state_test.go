package server

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/genie-ru/dbsc/clock"
	"github.com/genie-ru/dbsc/protocol/proof"
)

var t0 = time.Date(2026, 12, 15, 0, 0, 0, 0, time.UTC)

const deltaC = 2 * time.Minute

func newChallenges() (*Challenges, *clock.Fake) {
	c := clock.NewFake(t0)
	return NewChallenges(c, deltaC, 256), c
}

func TestChallengeIssueIsRandomAndLongEnough(t *testing.T) {
	cs, _ := newChallenges()
	a, err := cs.Issue(PurposeRefresh, "sid")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := cs.Issue(PurposeRefresh, "sid")
	if a == b {
		t.Fatal("two challenges are equal")
	}
	raw, err := base64.RawURLEncoding.DecodeString(a)
	if err != nil || len(raw)*8 < 256 {
		t.Fatalf("challenge %q decodes to %d bits (%v)", a, len(raw)*8, err)
	}
}

func TestChallengeConsume(t *testing.T) {
	t.Run("ok then used", func(t *testing.T) {
		cs, _ := newChallenges()
		c, _ := cs.Issue(PurposeRefresh, "sid")
		if err := cs.Consume(c, PurposeRefresh, "sid"); err != nil {
			t.Fatal(err)
		}
		if err := cs.Consume(c, PurposeRefresh, "sid"); !errors.Is(err, ErrUsed) {
			t.Fatalf("second consume err = %v, want ErrUsed", err)
		}
	})
	t.Run("unknown", func(t *testing.T) {
		cs, _ := newChallenges()
		if err := cs.Consume("nope", PurposeRefresh, "sid"); !errors.Is(err, ErrUnknownChallenge) {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("subject mismatch does not burn the challenge", func(t *testing.T) {
		cs, _ := newChallenges()
		c, _ := cs.Issue(PurposeRefresh, "victim")
		if err := cs.Consume(c, PurposeRefresh, "attacker"); !errors.Is(err, ErrSubjectMismatch) {
			t.Fatalf("err = %v", err)
		}
		if err := cs.Consume(c, PurposeRefresh, "victim"); err != nil {
			t.Fatalf("owner could not consume after a mismatched attempt: %v", err)
		}
	})
	t.Run("purpose mismatch", func(t *testing.T) {
		cs, _ := newChallenges()
		c, _ := cs.Issue(PurposeRegistration, "user")
		if err := cs.Consume(c, PurposeRefresh, "user"); !errors.Is(err, ErrSubjectMismatch) {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("expiry boundary", func(t *testing.T) {
		cs, clk := newChallenges()
		c1, _ := cs.Issue(PurposeRefresh, "sid")
		c2, _ := cs.Issue(PurposeRefresh, "sid")
		clk.Advance(deltaC)
		if err := cs.Consume(c1, PurposeRefresh, "sid"); err != nil {
			t.Fatalf("exactly Δc old should be accepted: %v", err)
		}
		clk.Advance(time.Nanosecond)
		if err := cs.Consume(c2, PurposeRefresh, "sid"); !errors.Is(err, ErrExpired) {
			t.Fatalf("err = %v, want ErrExpired", err)
		}
	})
	t.Run("revoke", func(t *testing.T) {
		cs, _ := newChallenges()
		c, _ := cs.Issue(PurposeRefresh, "sid")
		cs.RevokeSubject(PurposeRefresh, "sid")
		if err := cs.Consume(c, PurposeRefresh, "sid"); err == nil {
			t.Fatal("revoked challenge consumed")
		}
	})
	t.Run("take returns subject", func(t *testing.T) {
		cs, _ := newChallenges()
		c, _ := cs.Issue(PurposeRegistration, "alice")
		sub, err := cs.Take(c, PurposeRegistration)
		if err != nil || sub != "alice" {
			t.Fatalf("Take = %q, %v", sub, err)
		}
		if _, err := cs.Take(c, PurposeRegistration); !errors.Is(err, ErrUsed) {
			t.Fatalf("second Take err = %v", err)
		}
	})
}

func TestChallengeConcurrentConsumeOnce(t *testing.T) {
	cs, _ := newChallenges()
	c, _ := cs.Issue(PurposeRefresh, "sid")
	var ok atomic.Int32
	var wg sync.WaitGroup
	for range 50 {
		wg.Go(func() {
			if cs.Consume(c, PurposeRefresh, "sid") == nil {
				ok.Add(1)
			}
		})
	}
	wg.Wait()
	if ok.Load() != 1 {
		t.Fatalf("%d goroutines consumed the same challenge", ok.Load())
	}
}

func newKey(t *testing.T) *ecdsa.PublicKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return &k.PublicKey
}

func TestSessions(t *testing.T) {
	ss := NewSessions()
	a, err := ss.Create("alice", proof.ES256, newKey(t))
	if err != nil {
		t.Fatal(err)
	}
	b, _ := ss.Create("alice", proof.ES256, newKey(t))
	if a.ID == b.ID || len(a.ID) < 22 {
		t.Fatalf("session ids %q %q", a.ID, b.ID)
	}
	got, ok := ss.Get(a.ID)
	if !ok || got.Alg != proof.ES256 || !got.PublicKey.Equal(a.PublicKey) || got.State != Active {
		t.Fatalf("Get = %+v, %v", got, ok)
	}
	ss.Terminate(a.ID)
	if got, _ := ss.Get(a.ID); got.State != Terminated {
		t.Fatal("session not terminated")
	}
	if _, ok := ss.Get("unknown"); ok {
		t.Fatal("unknown session found")
	}
}

const cookieTTL = 10 * time.Minute

func TestCookies(t *testing.T) {
	clk := clock.NewFake(t0)
	cs := NewCookies(clk, cookieTTL, "auth_cookie")
	c, err := cs.Issue("sid")
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := base64.RawURLEncoding.DecodeString(c.Value)
	if len(raw)*8 < 256 {
		t.Fatalf("cookie has %d bits", len(raw)*8)
	}
	if c.Name != "auth_cookie" || !c.Secure || !c.HttpOnly || c.SameSite != http.SameSiteLaxMode || c.Path != "/" || c.MaxAge != 600 {
		t.Fatalf("cookie attributes = %+v", c)
	}
	if sid, err := cs.Lookup(c.Value); err != nil || sid != "sid" {
		t.Fatalf("Lookup = %q, %v", sid, err)
	}
	clk.Advance(cookieTTL)
	if _, err := cs.Lookup(c.Value); err != nil {
		t.Fatalf("exactly T old should be accepted: %v", err)
	}
	clk.Advance(time.Second)
	if _, err := cs.Lookup(c.Value); !errors.Is(err, ErrCookieExpired) {
		t.Fatalf("err = %v, want ErrCookieExpired (Max-Age is not trusted)", err)
	}
	if _, err := cs.Lookup(c.Value + "x"); !errors.Is(err, ErrUnknownCookie) {
		t.Fatalf("tampered cookie err = %v", err)
	}
	d, _ := cs.Issue("sid2")
	cs.RevokeSession("sid2")
	if _, err := cs.Lookup(d.Value); !errors.Is(err, ErrUnknownCookie) {
		t.Fatalf("revoked cookie err = %v", err)
	}
}

func TestAuth(t *testing.T) {
	a, err := NewAuth(map[string]string{"alice": "correct horse"})
	if err != nil {
		t.Fatal(err)
	}
	if id, err := a.Authenticate("alice", "correct horse"); err != nil || id != "alice" {
		t.Fatalf("Authenticate = %q, %v", id, err)
	}
	for _, tc := range [][2]string{{"alice", "wrong"}, {"bob", "correct horse"}, {"", ""}} {
		if _, err := a.Authenticate(tc[0], tc[1]); !errors.Is(err, ErrAuth) {
			t.Errorf("Authenticate(%q,%q) err = %v", tc[0], tc[1], err)
		}
	}
}

func TestConfigValidate(t *testing.T) {
	c := Config{}
	if err := c.Validate(); err != nil {
		t.Fatalf("defaults should validate: %v", err)
	}
	c.ChallengeBits = 64
	if err := c.Validate(); err == nil {
		t.Fatal("64-bit challenges accepted")
	}
	c.ChallengeBits = 130
	if err := c.Validate(); err == nil {
		t.Fatal("non-multiple-of-8 challenge length accepted")
	}
	if _, err := New(Config{ChallengeBits: 64}); err == nil {
		t.Fatal("New accepted an invalid config")
	}
}
