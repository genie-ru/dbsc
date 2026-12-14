package headers

import (
	"reflect"
	"testing"
)

func TestParseRegistrationSpecExamples(t *testing.T) {
	got := ParseRegistration([]string{`(ES256 RS256);path="reg";challenge="cv"`})
	want := []RegistrationEntry{{Algs: []string{"ES256", "RS256"}, Path: "reg", Challenge: "cv"}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v, want %+v", got, want)
	}

	got = ParseRegistration([]string{
		`(ES256);path="reg";challenge="cv";authorization="ac"`,
		`(RS256);path="reg2"`,
	})
	if len(got) != 2 || got[0].Authorization != "ac" || got[1].Path != "reg2" || got[1].Challenge != "" {
		t.Fatalf("multi-line parse = %+v", got)
	}
}

func TestParseRegistrationSkipsInvalid(t *testing.T) {
	got := ParseRegistration([]string{`ES256;path="x", (ES256);challenge="c", (ES256);path=1, (ES256);path="ok"`})
	if len(got) != 1 || got[0].Path != "ok" {
		t.Fatalf("got %+v, want only the valid entry", got)
	}
	if got := ParseRegistration([]string{`((`}); len(got) != 0 {
		t.Fatalf("unparsable header gave %+v", got)
	}
}

func TestRegistrationRoundTrip(t *testing.T) {
	in := []RegistrationEntry{{Algs: []string{"ES256"}, Path: "/dbsc/register", Challenge: "abc_-"}}
	v, err := FormatRegistration(in)
	if err != nil {
		t.Fatal(err)
	}
	if want := `(ES256);path="/dbsc/register";challenge="abc_-"`; v != want {
		t.Fatalf("FormatRegistration = %s, want %s", v, want)
	}
	if got := ParseRegistration([]string{v}); !reflect.DeepEqual(got, in) {
		t.Fatalf("round trip = %+v", got)
	}
}

func TestChallenge(t *testing.T) {
	v, err := FormatChallenge(ChallengeEntry{Challenge: "new challenge", SessionID: "my session"})
	if err != nil {
		t.Fatal(err)
	}
	if want := `"new challenge";id="my session"`; v != want {
		t.Fatalf("FormatChallenge = %s, want %s", v, want)
	}
	got := ParseChallenges([]string{`"c1";id="session 1", "c2";id="session 2"`, v})
	want := []ChallengeEntry{{"c1", "session 1"}, {"c2", "session 2"}, {"new challenge", "my session"}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("ParseChallenges = %+v", got)
	}
	if got := ParseChallenges([]string{`token;id="s"`, `"c"`}); len(got) != 1 || got[0].SessionID != "" {
		t.Fatalf("invalid items not skipped as expected: %+v", got)
	}
}

func TestString(t *testing.T) {
	v, err := FormatString("eyJ.x.y")
	if err != nil {
		t.Fatal(err)
	}
	if v != `"eyJ.x.y"` {
		t.Fatalf("FormatString = %s", v)
	}
	s, err := ParseString(`"session-id";ignored=1`)
	if err != nil || s != "session-id" {
		t.Fatalf("ParseString = %q, %v", s, err)
	}
	if _, err := ParseString(`token`); err == nil {
		t.Fatal("ParseString accepted a token")
	}
	if _, err := ParseString(""); err == nil {
		t.Fatal("ParseString accepted an empty header")
	}
}
