package instructions

import (
	"encoding/json/v2"
	"errors"
	"net/url"
	"testing"
)

var respURL, _ = url.Parse("https://example.com/dbsc/register")

func TestParseFillsDefaults(t *testing.T) {
	body := `{"session_identifier":"sid","scope":{"include_site":false,"scope_specification":[{"type":"exclude","path":"/static"}]},"credentials":[{"type":"cookie","name":"auth_cookie"}]}`
	in, err := Parse([]byte(body), respURL)
	if err != nil {
		t.Fatal(err)
	}
	if in.RefreshURL != "https://example.com/dbsc/register" {
		t.Errorf("RefreshURL default = %q", in.RefreshURL)
	}
	if in.Scope.Origin != "https://example.com" {
		t.Errorf("Origin default = %q", in.Scope.Origin)
	}
	r := in.Scope.ScopeSpecification[0]
	if r.Domain != "*" || r.Path != "/static" {
		t.Errorf("rule defaults = %+v", r)
	}
	if !in.Continues() {
		t.Error("Continues() = false for default")
	}
}

func TestParseResolvesRelativeRefreshURL(t *testing.T) {
	body := `{"session_identifier":"s","refresh_url":"/dbsc/refresh","scope":{"include_site":false},"credentials":[{"type":"cookie","name":"a"}]}`
	in, err := Parse([]byte(body), respURL)
	if err != nil {
		t.Fatal(err)
	}
	if in.RefreshURL != "https://example.com/dbsc/refresh" {
		t.Fatalf("RefreshURL = %q", in.RefreshURL)
	}
}

func TestParseRejects(t *testing.T) {
	cases := map[string]string{
		"missing session_identifier": `{"scope":{"include_site":false},"credentials":[{"type":"cookie","name":"a"}]}`,
		"missing scope":              `{"session_identifier":"s","credentials":[{"type":"cookie","name":"a"}]}`,
		"missing include_site":       `{"session_identifier":"s","scope":{},"credentials":[{"type":"cookie","name":"a"}]}`,
		"missing credentials":        `{"session_identifier":"s","scope":{"include_site":false}}`,
		"empty cookie name":          `{"session_identifier":"s","scope":{"include_site":false},"credentials":[{"type":"cookie","name":""}]}`,
		"non-cookie credential":      `{"session_identifier":"s","scope":{"include_site":false},"credentials":[{"type":"token","name":"a"}]}`,
		"bad rule type":              `{"session_identifier":"s","scope":{"include_site":false,"scope_specification":[{"type":"maybe"}]},"credentials":[{"type":"cookie","name":"a"}]}`,
		"duplicate key":              `{"session_identifier":"s","session_identifier":"t","scope":{"include_site":false},"credentials":[{"type":"cookie","name":"a"}]}`,
		"not json":                   `nope`,
	}
	for name, body := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := Parse([]byte(body), respURL); !errors.Is(err, ErrInvalid) {
				t.Fatalf("err = %v, want ErrInvalid", err)
			}
		})
	}
}

func TestTerminate(t *testing.T) {
	b, err := json.Marshal(Terminate())
	if err != nil {
		t.Fatal(err)
	}
	if string(b) != `{"continue":false}` {
		t.Fatalf("Terminate() JSON = %s", b)
	}
	in, err := Parse(b, respURL)
	if err != nil {
		t.Fatalf("continue:false must not require other keys: %v", err)
	}
	if in.Continues() {
		t.Fatal("Continues() = true for continue:false")
	}
}

func TestMarshalKeepsIncludeSiteFalse(t *testing.T) {
	f := false
	b, err := json.Marshal(Instructions{SessionIdentifier: "s", Scope: &Scope{IncludeSite: &f}, Credentials: []Credential{{Type: "cookie", Name: "a"}}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Parse(b, respURL); err != nil {
		t.Fatalf("marshalled instructions do not parse: %v (%s)", err, b)
	}
}
