package scope

import (
	"net/url"
	"testing"
	"time"

	"github.com/genie-ru/dbsc/protocol/instructions"
)

func mustURL(t *testing.T, s string) *url.URL {
	t.Helper()
	u, err := url.Parse(s)
	if err != nil {
		t.Fatal(err)
	}
	return u
}

func boolp(b bool) *bool { return &b }

// The example scope from the notes' §2 figure.
func exampleSession(t *testing.T) Session {
	return Session{
		Domain:          "example.com",
		ID:              "sid",
		RefreshURL:      mustURL(t, "https://example.com/refresh"),
		InstructionsURL: mustURL(t, "https://example.com/dbsc/register"),
		Scope: instructions.Scope{
			Origin:      "https://example.com",
			IncludeSite: boolp(true),
			ScopeSpecification: []instructions.Rule{
				{Type: "include", Domain: "*", Path: "/"},
				{Type: "exclude", Domain: "*", Path: "/static"},
				{Type: "include", Domain: "cdn.example.com", Path: "/static/app"},
			},
		},
		Credentials: []instructions.Credential{{Type: "cookie", Name: "auth_cookie", Attributes: "Path=/; Secure; HttpOnly; SameSite=Lax"}},
		Expiry:      time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC),
	}
}

func TestHostMatch(t *testing.T) {
	cases := []struct {
		pattern, host string
		want          bool
	}{
		{"*", "anything.test", true},
		{"*.example.com", "a.example.com", true},
		{"*.example.com", "a.b.example.com", true},
		{"*.example.com", "example.com", false}, // 定義 2.4
		{"*.example.com", "badexample.com", false},
		{"example.com", "example.com", true},
		{"example.com", "a.example.com", false},
	}
	for _, c := range cases {
		if got := HostMatch(c.pattern, c.host); got != c.want {
			t.Errorf("HostMatch(%q, %q) = %v, want %v", c.pattern, c.host, got, c.want)
		}
	}
}

func TestScanTakesLastMatch(t *testing.T) { // 補題 2.6
	s := exampleSession(t)
	cases := []struct {
		u     string
		typ   string
		istar int
	}{
		{"https://example.com/account", "include", 1},
		{"https://example.com/static/logo.png", "exclude", 2},
		{"https://cdn.example.com/static/app/main.js", "include", 3},
		{"https://example.com/staticfile", "include", 1}, // path prefix is segment-wise
	}
	for _, c := range cases {
		typ, i := Scan(s.Scope.ScopeSpecification, mustURL(t, c.u))
		if typ != c.typ || i != c.istar {
			t.Errorf("Scan(%s) = %s,%d want %s,%d", c.u, typ, i, c.typ, c.istar)
		}
	}
	if typ, i := Scan(nil, mustURL(t, "https://example.com/")); typ != "include" || i != 0 {
		t.Errorf("Scan with no rules = %s,%d", typ, i)
	}
}

func TestOrderMattersForMixedRules(t *testing.T) { // 命題 2.7
	u := mustURL(t, "https://example.com/x")
	a := []instructions.Rule{{Type: "include", Domain: "*", Path: "/"}, {Type: "exclude", Domain: "*", Path: "/"}}
	b := []instructions.Rule{a[1], a[0]}
	ta, _ := Scan(a, u)
	tb, _ := Scan(b, u)
	if ta == tb {
		t.Fatalf("expected order to matter, both gave %s", ta)
	}
}

func TestInScope(t *testing.T) {
	s := exampleSession(t)
	cases := map[string]bool{
		"https://example.com/account":                true,
		"https://sub.example.com/account":            true, // include_site
		"https://example.com/static/logo.png":        false,
		"https://cdn.example.com/static/app/main.js": true,
		"https://example.com/refresh":                false, // 定理 2.9
		"https://other.org/page":                     false,
		"http://example.com/account":                 false, // scheme is part of site
	}
	for u, want := range cases {
		if got := InScope(s, mustURL(t, u)); got != want {
			t.Errorf("InScope(%s) = %v, want %v", u, got, want)
		}
	}
	s.Scope.IncludeSite = boolp(false)
	if InScope(s, mustURL(t, "https://sub.example.com/account")) {
		t.Error("origin-scoped session matched another origin")
	}
}

func TestAllowed(t *testing.T) {
	s := exampleSession(t)
	if !Allowed(s, mustURL(t, "https://www.example.com")) {
		t.Error("same-site initiator rejected")
	}
	if Allowed(s, mustURL(t, "https://attacker.test")) {
		t.Error("cross-site initiator allowed without allowed_refresh_initiators")
	}
	s.Initiators = []string{"*.partner.test"}
	if !Allowed(s, mustURL(t, "https://app.partner.test")) {
		t.Error("listed initiator rejected")
	}
}

func TestDefer(t *testing.T) { // 定義 2.8
	s := exampleSession(t)
	now := time.Date(2026, 12, 15, 0, 0, 0, 0, time.UTC)
	base := Request{Method: "GET", URL: mustURL(t, "https://example.com/account"), Initiator: mustURL(t, "https://example.com")}
	if !Defer(base, s, now) {
		t.Fatal("all four conditions hold but Defer is false")
	}
	expired := s
	expired.Expiry = now
	if Defer(base, expired, now) {
		t.Error("expired session deferred")
	}
	withCookie := base
	withCookie.Cookies = []StoredCookie{stored(t, "auth_cookie", "Path=/; Secure; HttpOnly; SameSite=Lax")}
	if Defer(withCookie, s, now) {
		t.Error("deferred although cookie present")
	}
	cross := base
	cross.Initiator = mustURL(t, "https://attacker.test")
	if Defer(cross, s, now) {
		t.Error("cross-site initiator caused a deferral")
	}
	already := base
	already.Deferred = map[string]bool{Key(s.Domain, s.ID): true}
	if Defer(already, s, now) {
		t.Error("session deferred twice for the same request")
	}
	refresh := base
	refresh.URL = s.RefreshURL
	if Defer(refresh, s, now) {
		t.Error("refresh request deferred (定理 2.9)")
	}
}

func TestRegistrableDomain(t *testing.T) {
	cases := map[string]string{"a.example.co.uk": "example.co.uk", "localhost": "localhost", "127.0.0.1": "127.0.0.1"}
	for host, want := range cases {
		if got := RegistrableDomain(host); got != want {
			t.Errorf("RegistrableDomain(%s) = %s, want %s", host, got, want)
		}
	}
}
