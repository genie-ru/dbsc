// Package scope implements the client-side predicates of the DBSC notes §2
// (spec §8.2–§8.6): which requests a session covers and when to defer them.
package scope

import (
	"net"
	"net/url"
	"strings"
	"time"

	"golang.org/x/net/publicsuffix"

	"github.com/genie-ru/dbsc/protocol/instructions"
)

// Session is the client's view of a registered session (定義 2.2).
type Session struct {
	Domain     string // registrable domain
	ID         string
	RefreshURL *url.URL
	// InstructionsURL is the response URL that delivered the instructions;
	// credential attribute defaults are relative to it.
	InstructionsURL *url.URL
	Scope           instructions.Scope
	Credentials     []instructions.Credential
	Expiry          time.Time
	Initiators      []string // allowed_refresh_initiators
}

// Request is an outgoing request as seen by Defer (定義 2.1).
type Request struct {
	Method    string
	URL       *url.URL
	Initiator *url.URL        // origin of the page that started the request
	Cookies   []StoredCookie  // cookies the client would attach
	Deferred  map[string]bool // keys from Key; already deferred for this request
}

// Key identifies a session within a request's deferred set.
func Key(domain, id string) string { return domain + "\x00" + id }

// RegistrableDomain returns the eTLD+1 of host, or host itself for IPs and
// hosts without a public suffix (such as localhost).
func RegistrableDomain(host string) string {
	if net.ParseIP(host) != nil {
		return host
	}
	d, err := publicsuffix.EffectiveTLDPlusOne(host)
	if err != nil {
		return host
	}
	return d
}

func site(u *url.URL) string     { return u.Scheme + "://" + RegistrableDomain(u.Hostname()) }
func originOf(u *url.URL) string { return u.Scheme + "://" + u.Host }

// HostMatch implements 定義 2.4 (spec §8.4).
func HostMatch(pattern, host string) bool {
	switch {
	case pattern == "*":
		return true
	case strings.HasPrefix(pattern, "*."):
		suffix := pattern[1:] // ".example.com"
		return len(host) > len(suffix) && strings.HasSuffix(host, suffix)
	default:
		return host == pattern
	}
}

func pathMatch(p, path string) bool {
	if path == "" {
		path = "/"
	}
	if p == "/" || path == p {
		return true
	}
	return strings.HasPrefix(path, strings.TrimSuffix(p, "/")+"/")
}

// Scan checks rules from last to first and returns the type of the first match
// and its 1-based index i* (補題 2.6). With no match it returns "include", 0.
func Scan(rules []instructions.Rule, u *url.URL) (string, int) {
	for i := len(rules) - 1; i >= 0; i-- {
		r := rules[i]
		if HostMatch(r.Domain, u.Hostname()) && pathMatch(r.Path, u.Path) {
			return r.Type, i + 1
		}
	}
	return "include", 0
}

func sameScope(s Session, u *url.URL) bool {
	o, err := url.Parse(s.Scope.Origin)
	if err != nil {
		return false
	}
	if s.Scope.Site() {
		return site(u) == site(o)
	}
	return originOf(u) == originOf(o)
}

func sameResource(a, b *url.URL) bool {
	return a != nil && b != nil && a.Scheme == b.Scheme && a.Host == b.Host && a.Path == b.Path
}

// InScope implements 定義 2.5: Base ∧ u ≠ u_ref ∧ Scan = include.
func InScope(s Session, u *url.URL) bool {
	if !sameScope(s, u) || sameResource(u, s.RefreshURL) {
		return false
	}
	typ, _ := Scan(s.Scope.ScopeSpecification, u)
	return typ == "include"
}

// Allowed implements spec §8.3: the initiator is same-site/same-origin with
// the session, or matches an allowed_refresh_initiators pattern.
func Allowed(s Session, initiator *url.URL) bool {
	if initiator == nil {
		return false
	}
	if sameScope(s, initiator) {
		return true
	}
	for _, p := range s.Initiators {
		if HostMatch(p, initiator.Hostname()) {
			return true
		}
	}
	return false
}

// Defer implements 定義 2.8.
func Defer(r Request, s Session, now time.Time) bool {
	return now.Before(s.Expiry) &&
		!r.Deferred[Key(s.Domain, s.ID)] &&
		InScope(s, r.URL) &&
		Allowed(s, r.Initiator) &&
		Missing(s, r)
}
