// Package instructions defines the JSON session instruction format (spec §9.6–§9.9).
package instructions

import (
	"encoding/json/v2"
	"errors"
	"fmt"
	"net/url"
)

// ErrInvalid reports instructions that do not satisfy §9.6–§9.9.
var ErrInvalid = errors.New("instructions: invalid")

// Instructions is the body of a registration or refresh response.
type Instructions struct {
	SessionIdentifier        string       `json:"session_identifier,omitempty"`
	RefreshURL               string       `json:"refresh_url,omitempty"`
	Continue                 *bool        `json:"continue,omitzero"`
	Scope                    *Scope       `json:"scope,omitzero"`
	Credentials              []Credential `json:"credentials,omitzero"`
	AllowedRefreshInitiators []string     `json:"allowed_refresh_initiators,omitempty"`
}

// Scope is the JSON session scope (§9.7).
type Scope struct {
	Origin string `json:"origin,omitempty"`
	// IncludeSite is required; a pointer distinguishes "false" from "absent".
	IncludeSite        *bool  `json:"include_site,omitzero"`
	ScopeSpecification []Rule `json:"scope_specification,omitempty"`
}

// Site reports whether the scope covers the whole site.
func (s Scope) Site() bool { return s.IncludeSite != nil && *s.IncludeSite }

// Rule is a JSON session scope rule (§9.8).
type Rule struct {
	Type   string `json:"type"`
	Domain string `json:"domain,omitempty"`
	Path   string `json:"path,omitempty"`
}

// Credential is a JSON session credential (§9.9).
type Credential struct {
	Type       string `json:"type"`
	Name       string `json:"name"`
	Attributes string `json:"attributes,omitempty"`
}

// Continues reports whether the session should continue (default true).
func (in Instructions) Continues() bool { return in.Continue == nil || *in.Continue }

// Terminate returns {"continue": false}.
func Terminate() Instructions {
	f := false
	return Instructions{Continue: &f}
}

// Parse decodes body strictly (duplicate names rejected), validates required
// keys unless continue is false, and fills defaults relative to responseURL.
func Parse(body []byte, responseURL *url.URL) (Instructions, error) {
	var in Instructions
	if err := json.Unmarshal(body, &in); err != nil {
		return Instructions{}, fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	if !in.Continues() {
		return in, nil
	}
	switch {
	case in.SessionIdentifier == "":
		return Instructions{}, fmt.Errorf("%w: missing session_identifier", ErrInvalid)
	case in.Scope == nil:
		return Instructions{}, fmt.Errorf("%w: missing scope", ErrInvalid)
	case in.Scope.IncludeSite == nil:
		return Instructions{}, fmt.Errorf("%w: missing scope.include_site", ErrInvalid)
	case in.Credentials == nil:
		return Instructions{}, fmt.Errorf("%w: missing credentials", ErrInvalid)
	}
	for _, c := range in.Credentials {
		if c.Type != "cookie" || c.Name == "" {
			return Instructions{}, fmt.Errorf("%w: credential %+v", ErrInvalid, c)
		}
	}
	for i := range in.Scope.ScopeSpecification {
		r := &in.Scope.ScopeSpecification[i]
		if r.Type != "include" && r.Type != "exclude" {
			return Instructions{}, fmt.Errorf("%w: rule type %q", ErrInvalid, r.Type)
		}
		if r.Domain == "" {
			r.Domain = "*"
		}
		if r.Path == "" {
			r.Path = "/"
		}
	}
	ref := responseURL
	if in.RefreshURL != "" {
		u, err := responseURL.Parse(in.RefreshURL)
		if err != nil {
			return Instructions{}, fmt.Errorf("%w: refresh_url: %v", ErrInvalid, err)
		}
		ref = u
	}
	in.RefreshURL = ref.String()
	if in.Scope.Origin == "" {
		in.Scope.Origin = responseURL.Scheme + "://" + responseURL.Host
	}
	return in, nil
}
