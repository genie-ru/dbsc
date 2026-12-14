package scope

import (
	"net/http"
	"testing"

	"github.com/genie-ru/dbsc/protocol/instructions"
)

func TestCredentialAttrsDefaults(t *testing.T) {
	setURL := mustURL(t, "https://app.example.com/dbsc/register")
	a, err := CredentialAttrs(instructions.Credential{Type: "cookie", Name: "c"}, setURL)
	if err != nil {
		t.Fatal(err)
	}
	want := CookieAttrs{Domain: "app.example.com", HostOnly: true, Path: "/dbsc", SameSite: http.SameSiteDefaultMode}
	if a != want {
		t.Fatalf("defaults = %+v, want %+v", a, want)
	}

	a, err = CredentialAttrs(instructions.Credential{Type: "cookie", Name: "c",
		Attributes: "Domain=.Example.com; Path=/; Secure; HttpOnly; SameSite=None; Max-Age=60"}, setURL)
	if err != nil {
		t.Fatal(err)
	}
	want = CookieAttrs{Domain: "example.com", Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteNoneMode}
	if a != want {
		t.Fatalf("explicit = %+v, want %+v (Max-Age must not matter)", a, want)
	}
}

func TestCredentialAttrsRejectsPartitioned(t *testing.T) { // spec §8.9 step 9.6
	_, err := CredentialAttrs(instructions.Credential{Type: "cookie", Name: "c", Attributes: "Secure; Partitioned"}, mustURL(t, "https://example.com/"))
	if err == nil {
		t.Fatal("Partitioned credential accepted")
	}
}

func TestDefaultPath(t *testing.T) {
	for in, want := range map[string]string{"": "/", "/": "/", "/a": "/", "/a/b": "/a", "/a/b/": "/a/b"} {
		if got := defaultPath(in); got != want {
			t.Errorf("defaultPath(%q) = %q, want %q", in, got, want)
		}
	}
}

// credSession is a session bound to one cookie with the server's attributes.
func credSession(t *testing.T, attrs string) Session {
	s := exampleSession(t)
	s.InstructionsURL = mustURL(t, "https://example.com/dbsc/register")
	s.Credentials = []instructions.Credential{{Type: "cookie", Name: "auth_cookie", Attributes: attrs}}
	return s
}

const serverAttrs = "Path=/; Secure; HttpOnly; SameSite=Lax"

func stored(t *testing.T, name, setCookieAttrs string) StoredCookie {
	t.Helper()
	c, err := http.ParseSetCookie(name + "=v; " + setCookieAttrs)
	if err != nil {
		t.Fatal(err)
	}
	return StoredCookie{Name: name, Attrs: AttrsFromSetCookie(c, mustURL(t, "https://example.com/dbsc/register"))}
}

func req(t *testing.T, method, u string, cookies ...StoredCookie) Request {
	return Request{Method: method, URL: mustURL(t, u), Initiator: mustURL(t, "https://example.com"), Cookies: cookies}
}

func TestMissingComparesAttributes(t *testing.T) { // spec §8.6 step 1.2
	s := credSession(t, serverAttrs)
	cases := []struct {
		name    string
		cookie  StoredCookie
		missing bool
	}{
		{"identical attributes", stored(t, "auth_cookie", serverAttrs), false},
		{"Max-Age differs only", stored(t, "auth_cookie", serverAttrs+"; Max-Age=5"), false},
		{"not HttpOnly (set by script)", stored(t, "auth_cookie", "Path=/; Secure; SameSite=Lax"), true},
		{"not Secure", stored(t, "auth_cookie", "Path=/; HttpOnly; SameSite=Lax"), true},
		{"tossed from a sibling with Domain", stored(t, "auth_cookie", "Domain=example.com; "+serverAttrs), true},
		{"other path", stored(t, "auth_cookie", "Path=/api; Secure; HttpOnly; SameSite=Lax"), true},
		{"other SameSite", stored(t, "auth_cookie", "Path=/; Secure; HttpOnly; SameSite=Strict"), true},
		{"other name", stored(t, "session", serverAttrs), true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := Missing(s, req(t, "GET", "https://example.com/api/me", c.cookie)); got != c.missing {
				t.Fatalf("Missing = %v, want %v", got, c.missing)
			}
		})
	}
	if !Missing(s, req(t, "GET", "https://example.com/api/me")) {
		t.Error("no cookie at all should be missing")
	}
}

func TestSameSiteUnsetEqualsDefault(t *testing.T) {
	s := credSession(t, "Path=/; Secure; HttpOnly")
	if Missing(s, req(t, "GET", "https://example.com/x", stored(t, "auth_cookie", "Path=/; Secure; HttpOnly"))) {
		t.Fatal("unset SameSite on both sides should match")
	}
}

func TestMissingGateSkipsCredentialsThatWouldNotBeAttached(t *testing.T) { // spec §8.6 step 1.1
	t.Run("path does not cover the request", func(t *testing.T) {
		s := credSession(t, "Path=/admin; Secure; HttpOnly; SameSite=Lax")
		if Missing(s, req(t, "GET", "https://example.com/public")) {
			t.Fatal("credential scoped to /admin counted as missing for /public")
		}
		if !Missing(s, req(t, "GET", "https://example.com/admin/users")) {
			t.Fatal("credential not checked under its own path")
		}
		if Missing(s, req(t, "GET", "https://example.com/administrator")) {
			t.Fatal("path match must be segment-wise")
		}
	})
	t.Run("secure cookie over http", func(t *testing.T) {
		s := credSession(t, serverAttrs)
		if Missing(s, req(t, "GET", "http://example.com/x")) {
			t.Fatal("Secure credential counted as missing on an http request")
		}
	})
	t.Run("host-only cookie on another host", func(t *testing.T) {
		s := credSession(t, serverAttrs)
		if Missing(s, req(t, "GET", "https://sub.example.com/x")) {
			t.Fatal("host-only credential counted as missing on a subdomain")
		}
	})
	t.Run("SameSite on cross-site requests", func(t *testing.T) {
		cross := func(method string, attrs string) bool {
			s := credSession(t, attrs)
			r := req(t, method, "https://example.com/x")
			r.Initiator = mustURL(t, "https://other.test")
			return Missing(s, r)
		}
		if cross("GET", "Path=/; Secure; SameSite=Strict") {
			t.Error("Strict credential checked on a cross-site request")
		}
		if cross("POST", "Path=/; Secure; SameSite=Lax") {
			t.Error("Lax credential checked on a cross-site POST")
		}
		if !cross("GET", "Path=/; Secure; SameSite=Lax") {
			t.Error("Lax credential not checked on a cross-site GET")
		}
		if !cross("POST", "Path=/; Secure; SameSite=None") {
			t.Error("None credential not checked on a cross-site POST")
		}
	})
}
