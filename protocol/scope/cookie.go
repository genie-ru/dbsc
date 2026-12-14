package scope

import (
	"errors"
	"net"
	"net/http"
	"net/url"
	"strings"

	"github.com/genie-ru/dbsc/protocol/instructions"
)

// CookieAttrs are the cookie attributes spec §8.6 compares: Domain, Path,
// Secure, HttpOnly and SameSite, normalized with the RFC 6265bis defaults.
// Max-Age and Expires are deliberately absent.
type CookieAttrs struct {
	Domain   string // lower case, no leading dot
	HostOnly bool   // true when the cookie had no Domain attribute
	Path     string
	Secure   bool
	HttpOnly bool
	SameSite http.SameSite // Default, Lax, Strict or None; unset becomes Default
}

// StoredCookie is a cookie the client would attach, with its stored attributes.
// A Cookie request header carries no attributes, so they come from the jar.
type StoredCookie struct {
	Name  string
	Attrs CookieAttrs
}

// AttrsFromSetCookie normalizes a Set-Cookie line received in a response to setURL.
func AttrsFromSetCookie(c *http.Cookie, setURL *url.URL) CookieAttrs {
	a := CookieAttrs{Path: c.Path, Secure: c.Secure, HttpOnly: c.HttpOnly, SameSite: c.SameSite}
	if d := strings.TrimPrefix(strings.ToLower(c.Domain), "."); d != "" {
		a.Domain = d
	} else {
		a.Domain, a.HostOnly = strings.ToLower(setURL.Hostname()), true
	}
	if !strings.HasPrefix(a.Path, "/") {
		a.Path = defaultPath(setURL.Path)
	}
	if a.SameSite == 0 {
		a.SameSite = http.SameSiteDefaultMode
	}
	return a
}

// ErrPartitioned reports a credential with the Partitioned attribute, which
// spec §8.9 step 9.6 forbids.
var ErrPartitioned = errors.New("scope: partitioned credential")

// CredentialAttrs parses a credential's attributes "like a normal Set-Cookie
// line, using the same default values" (spec §9.6), relative to setURL, the
// response that delivered the session instructions.
func CredentialAttrs(cred instructions.Credential, setURL *url.URL) (CookieAttrs, error) {
	line := cred.Name + "=x"
	if cred.Attributes != "" {
		line += "; " + cred.Attributes
	}
	c, err := http.ParseSetCookie(line)
	if err != nil {
		return CookieAttrs{}, err
	}
	if c.Partitioned {
		return CookieAttrs{}, ErrPartitioned
	}
	return AttrsFromSetCookie(c, setURL), nil
}

// defaultPath is the RFC 6265bis §5.1.4 default-path of a request path.
func defaultPath(p string) string {
	if !strings.HasPrefix(p, "/") {
		return "/"
	}
	i := strings.LastIndex(p, "/")
	if i == 0 {
		return "/"
	}
	return p[:i]
}

func domainMatch(host string, a CookieAttrs) bool {
	host = strings.ToLower(host)
	if a.HostOnly || net.ParseIP(host) != nil {
		return host == a.Domain
	}
	return host == a.Domain || strings.HasSuffix(host, "."+a.Domain)
}

func cookiePathMatch(reqPath, cookiePath string) bool {
	if reqPath == "" {
		reqPath = "/"
	}
	if reqPath == cookiePath {
		return true
	}
	if !strings.HasPrefix(reqPath, cookiePath) {
		return false
	}
	return strings.HasSuffix(cookiePath, "/") || reqPath[len(cookiePath)] == '/'
}

// wouldAttach approximates the RFC 6265bis §5.4 attachment rules used as the
// gate in spec §8.6 step 1.1. SameSite is judged from the initiator: a
// cross-site request gets Strict cookies never and Lax (or unset, treated as
// Lax by default) cookies only for safe methods, standing in for top-level
// navigations, which this client cannot tell apart.
func wouldAttach(a CookieAttrs, r Request) bool {
	if !domainMatch(r.URL.Hostname(), a) || !cookiePathMatch(r.URL.Path, a.Path) {
		return false
	}
	if a.Secure && r.URL.Scheme != "https" {
		return false
	}
	if r.Initiator != nil && site(r.Initiator) != site(r.URL) {
		switch a.SameSite {
		case http.SameSiteStrictMode:
			return false
		case http.SameSiteLaxMode, http.SameSiteDefaultMode:
			if r.Method != http.MethodGet && r.Method != http.MethodHead && r.Method != "" {
				return false
			}
		}
	}
	return true
}

// Missing implements spec §8.6: a credential is missing when a cookie with its
// attributes would be attached to the request, but no attached cookie has its
// name and the same Domain, Path, Secure, HttpOnly and SameSite.
func Missing(s Session, r Request) bool {
	for _, cred := range s.Credentials {
		want, err := CredentialAttrs(cred, s.InstructionsURL)
		if err != nil {
			continue // rejected when the session was created
		}
		if !wouldAttach(want, r) {
			continue
		}
		found := false
		for _, c := range r.Cookies {
			if c.Name == cred.Name && c.Attrs == want {
				found = true
				break
			}
		}
		if !found {
			return true
		}
	}
	return false
}
