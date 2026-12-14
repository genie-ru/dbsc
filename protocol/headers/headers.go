// Package headers formats and parses the DBSC HTTP headers (spec §9.1–§9.4)
// as RFC 9651 Structured Fields.
package headers

import (
	"errors"

	"github.com/dunglas/httpsfv"
)

// Header names.
const (
	Registration = "Secure-Session-Registration"
	Challenge    = "Secure-Session-Challenge"
	Response     = "Secure-Session-Response"
	SessionID    = "Sec-Secure-Session-Id"
)

// RegistrationEntry is one member of Secure-Session-Registration.
type RegistrationEntry struct {
	Algs          []string
	Path          string
	Challenge     string
	Authorization string
}

// FormatRegistration serializes entries as an sf-list of inner lists.
func FormatRegistration(entries []RegistrationEntry) (string, error) {
	l := make(httpsfv.List, 0, len(entries))
	for _, e := range entries {
		il := httpsfv.InnerList{Params: httpsfv.NewParams()}
		for _, a := range e.Algs {
			il.Items = append(il.Items, httpsfv.NewItem(httpsfv.Token(a)))
		}
		il.Params.Add("path", e.Path)
		if e.Challenge != "" {
			il.Params.Add("challenge", e.Challenge)
		}
		if e.Authorization != "" {
			il.Params.Add("authorization", e.Authorization)
		}
		l = append(l, il)
	}
	return httpsfv.Marshal(l)
}

// ParseRegistration parses all Secure-Session-Registration field lines.
// Members that are not inner lists of tokens with a string "path" are skipped (§8.10).
func ParseRegistration(values []string) []RegistrationEntry {
	l, err := httpsfv.UnmarshalList(values)
	if err != nil {
		return nil
	}
	var out []RegistrationEntry
	for _, m := range l {
		il, ok := m.(httpsfv.InnerList)
		if !ok {
			continue
		}
		path, ok := stringParam(il.Params, "path")
		if !ok {
			continue
		}
		e := RegistrationEntry{Path: path}
		valid := true
		for _, it := range il.Items {
			tok, ok := it.Value.(httpsfv.Token)
			if !ok {
				valid = false
				break
			}
			e.Algs = append(e.Algs, string(tok))
		}
		if !valid {
			continue
		}
		e.Challenge, _ = stringParam(il.Params, "challenge")
		e.Authorization, _ = stringParam(il.Params, "authorization")
		out = append(out, e)
	}
	return out
}

// ChallengeEntry is one challenge and the session it is for.
type ChallengeEntry struct {
	Challenge string
	SessionID string
}

// FormatChallenge emits `"challenge";id="sid"`. A single item serializes the
// same as a one-member list, so it parses under both readings of §9.2.
func FormatChallenge(c ChallengeEntry) (string, error) {
	it := httpsfv.NewItem(c.Challenge)
	it.Params.Add("id", c.SessionID)
	return httpsfv.Marshal(it)
}

// ParseChallenges parses all Secure-Session-Challenge field lines as a list
// (§8.7). Members that are not strings are skipped; a missing id yields "".
func ParseChallenges(values []string) []ChallengeEntry {
	l, err := httpsfv.UnmarshalList(values)
	if err != nil {
		return nil
	}
	var out []ChallengeEntry
	for _, m := range l {
		it, ok := m.(httpsfv.Item)
		if !ok {
			continue
		}
		c, ok := it.Value.(string)
		if !ok {
			continue
		}
		id, _ := stringParam(it.Params, "id")
		out = append(out, ChallengeEntry{Challenge: c, SessionID: id})
	}
	return out
}

// FormatString serializes v as an sf-string (Secure-Session-Response, Sec-Secure-Session-Id).
func FormatString(v string) (string, error) {
	return httpsfv.Marshal(httpsfv.NewItem(v))
}

// ErrNotString reports a header that is not a single sf-string.
var ErrNotString = errors.New("headers: not an sf-string")

// ParseString parses an sf-string header and ignores its parameters (§9.3, §9.4).
func ParseString(value string) (string, error) {
	if value == "" {
		return "", ErrNotString
	}
	it, err := httpsfv.UnmarshalItem([]string{value})
	if err != nil {
		return "", errors.Join(ErrNotString, err)
	}
	s, ok := it.Value.(string)
	if !ok {
		return "", ErrNotString
	}
	return s, nil
}

func stringParam(p *httpsfv.Params, name string) (string, bool) {
	if p == nil {
		return "", false
	}
	v, ok := p.Get(name)
	if !ok {
		return "", false
	}
	s, ok := v.(string)
	return s, ok
}
