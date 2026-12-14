package client

import (
	"context"
	"net/http"
	"net/url"
	"testing"
	"time"

	"github.com/genie-ru/dbsc/clock"
	"github.com/genie-ru/dbsc/protocol/instructions"
	"github.com/genie-ru/dbsc/protocol/scope"
)

func TestJarStoredKeepsAttributes(t *testing.T) {
	j := NewJar(clock.NewFake(t0))
	u, _ := url.Parse("https://example.com/dbsc/refresh")
	j.SetCookies(u, []*http.Cookie{{Name: "a", Value: "1", Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode, MaxAge: 60}})
	got := j.Stored(mustParse(t, "https://example.com/api/me"))
	want := scope.CookieAttrs{Domain: "example.com", HostOnly: true, Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode}
	if len(got) != 1 || got[0].Name != "a" || got[0].Attrs != want {
		t.Fatalf("Stored = %+v", got)
	}

	// Same name, domain and path replaces the cookie, attributes included.
	j.SetCookies(u, []*http.Cookie{{Name: "a", Value: "2", Path: "/", Secure: true}})
	got = j.Stored(mustParse(t, "https://example.com/api/me"))
	if len(got) != 1 || got[0].Attrs.HttpOnly {
		t.Fatalf("replacement not reflected: %+v", got)
	}
}

func mustParse(t *testing.T, s string) *url.URL {
	t.Helper()
	u, err := url.Parse(s)
	if err != nil {
		t.Fatal(err)
	}
	return u
}

// A same-named cookie without the server's attributes (for example one written
// by script or tossed from a sibling domain) does not satisfy the credential,
// so the client still refreshes and gets a genuine cookie back.
func TestLookalikeCookieDoesNotSatisfyCredential(t *testing.T) {
	e := newEnv(t)
	e.login()
	e.clock.Advance(cookieTTL + time.Second)
	u := mustParse(t, e.url("/"))
	e.c.Jar.SetCookies(u, []*http.Cookie{{Name: "auth_cookie", Value: "lookalike", Path: "/", Secure: true, MaxAge: 3600}})

	if code := e.get(context.Background(), "/api/me"); code != 200 {
		t.Fatalf("status %d", code)
	}
	if n := e.refreshN.Load(); n != 1 {
		t.Fatalf("%d refreshes; the lookalike cookie suppressed the refresh", n)
	}
	for _, c := range e.c.Jar.Stored(u) {
		if c.Name == "auth_cookie" && !c.Attrs.HttpOnly {
			t.Fatal("lookalike cookie survived the refresh")
		}
	}
}

func TestPartitionedCredentialRejected(t *testing.T) {
	m := New(Options{Clock: clock.NewFake(t0)}).Manager
	f := false
	in := instructions.Instructions{
		SessionIdentifier: "s",
		RefreshURL:        "https://example.com/dbsc/refresh",
		Scope:             &instructions.Scope{Origin: "https://example.com", IncludeSite: &f},
		Credentials:       []instructions.Credential{{Type: "cookie", Name: "c", Attributes: "Secure; Partitioned"}},
	}
	if _, err := m.sessionFrom(in, mustParse(t, "https://example.com/dbsc/register")); err == nil {
		t.Fatal("session with a Partitioned credential accepted")
	}
}
