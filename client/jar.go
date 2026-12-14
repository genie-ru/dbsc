package client

import (
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"sync"
	"time"

	"golang.org/x/net/publicsuffix"

	"github.com/genie-ru/dbsc/clock"
	"github.com/genie-ru/dbsc/protocol/scope"
)

// Jar wraps net/http/cookiejar for two things the standard jar cannot do:
// Max-Age expiry follows an injectable clock (the standard jar reads the system
// clock), and each cookie's attributes are kept, because spec §8.6 compares
// them and a Cookie request header carries none.
type Jar struct {
	inner *cookiejar.Jar
	clock clock.Clock
	mu    sync.Mutex
	// entries mirrors the inner jar's storage key: domain, host-only, path, name.
	entries map[string]jarEntry
}

type jarEntry struct {
	name, value string
	attrs       scope.CookieAttrs
	expires     time.Time // zero for session cookies
}

// NewJar returns an empty jar using the public suffix list.
func NewJar(c clock.Clock) *Jar {
	inner, _ := cookiejar.New(&cookiejar.Options{PublicSuffixList: publicsuffix.List})
	return &Jar{inner: inner, clock: c, entries: map[string]jarEntry{}}
}

func entryKey(name string, a scope.CookieAttrs) string {
	h := "d"
	if a.HostOnly {
		h = "h"
	}
	return h + "|" + a.Domain + "|" + a.Path + "|" + name
}

// SetCookies stores cookies, recording their attributes and their expiry on the jar's clock.
func (j *Jar) SetCookies(u *url.URL, cookies []*http.Cookie) {
	j.inner.SetCookies(u, cookies)
	j.mu.Lock()
	defer j.mu.Unlock()
	now := j.clock.Now()
	for _, c := range cookies {
		a := scope.AttrsFromSetCookie(c, u)
		k := entryKey(c.Name, a)
		e := jarEntry{name: c.Name, value: c.Value, attrs: a}
		switch {
		case c.MaxAge < 0:
			delete(j.entries, k)
			continue
		case c.MaxAge > 0:
			e.expires = now.Add(time.Duration(c.MaxAge) * time.Second)
		case !c.Expires.IsZero():
			if !now.Before(c.Expires) {
				delete(j.entries, k)
				continue
			}
			e.expires = c.Expires
		}
		j.entries[k] = e
	}
}

// Stored returns the cookies Cookies(u) would return, with their attributes.
func (j *Jar) Stored(u *url.URL) []scope.StoredCookie {
	all := j.inner.Cookies(u)
	j.mu.Lock()
	defer j.mu.Unlock()
	now := j.clock.Now()
	var out []scope.StoredCookie
	for _, c := range all {
		e, ok := j.lookup(c)
		if !ok || (!e.expires.IsZero() && !now.Before(e.expires)) {
			continue
		}
		out = append(out, scope.StoredCookie{Name: e.name, Attrs: e.attrs})
	}
	return out
}

// Cookies returns the cookies for u that have not expired on the jar's clock.
func (j *Jar) Cookies(u *url.URL) []*http.Cookie {
	all := j.inner.Cookies(u)
	j.mu.Lock()
	defer j.mu.Unlock()
	now := j.clock.Now()
	out := all[:0]
	for _, c := range all {
		if e, ok := j.lookup(c); ok && !e.expires.IsZero() && !now.Before(e.expires) {
			continue
		}
		out = append(out, c)
	}
	return out
}

// lookup finds the entry behind a cookie returned by the inner jar. The inner
// jar returns only name and value, so match on both.
func (j *Jar) lookup(c *http.Cookie) (jarEntry, bool) {
	for _, e := range j.entries {
		if e.name == c.Name && e.value == c.Value {
			return e, true
		}
	}
	return jarEntry{}, false
}
