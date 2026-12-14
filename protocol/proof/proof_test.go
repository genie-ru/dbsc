package proof

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"strings"
	"testing"
)

// testSigner is a minimal Signer backed by an in-memory key.
type testSigner struct{ priv *ecdsa.PrivateKey }

func newTestSigner(t *testing.T) *testSigner {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return &testSigner{priv: k}
}

func (s *testSigner) Alg() Alg { return ES256 }
func (s *testSigner) PublicJWK() JWK {
	j, err := JWKFromPublicKey(&s.priv.PublicKey)
	if err != nil {
		panic(err)
	}
	return j
}
func (s *testSigner) Sign(in []byte) ([]byte, error) { return SignES256(s.priv, in) }

// craft assembles a token from raw JSON parts, signing with s when s is non-nil.
func craft(t *testing.T, header, payload string, s *testSigner) string {
	t.Helper()
	input := b64.EncodeToString([]byte(header)) + "." + b64.EncodeToString([]byte(payload))
	if s == nil {
		return input + "."
	}
	sig, err := s.Sign([]byte(input))
	if err != nil {
		t.Fatal(err)
	}
	return input + "." + b64.EncodeToString(sig)
}

// RFC 7515 Appendix A.3: ES256 example.
func TestVerifyES256RFC7515A3(t *testing.T) {
	jwk := JWK{Kty: "EC", Crv: "P-256",
		X: "f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU",
		Y: "x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0"}
	pub, err := jwk.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	input := "eyJhbGciOiJFUzI1NiJ9.eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ"
	sig, _ := b64.DecodeString("DtEhU3ljbEg8L38VWAfUAqOyKAM6-Xx-F4GawxaepmXFCgfTjDxw5djxLa8ISlSApmWQxfKTUJqPP3-Kg6NU1Q")
	if !VerifyES256(pub, []byte(input), sig) {
		t.Fatal("RFC 7515 A.3 signature did not verify")
	}
	sig[0] ^= 1
	if VerifyES256(pub, []byte(input), sig) {
		t.Fatal("tampered signature verified")
	}
}

func TestRegistrationRoundTrip(t *testing.T) {
	s := newTestSigner(t)
	tok, err := Create(s, Claims{JTI: "c0", Authorization: "ac"}, true)
	if err != nil {
		t.Fatal(err)
	}
	v, err := VerifySelfSigned(tok, []Alg{ES256})
	if err != nil {
		t.Fatalf("VerifySelfSigned: %v", err)
	}
	if v.Claims.JTI != "c0" || v.Claims.Authorization != "ac" {
		t.Fatalf("claims = %+v", v.Claims)
	}
	if v.JWK == nil || v.JWK.X != s.PublicJWK().X {
		t.Fatal("registration proof did not return the signer's JWK")
	}
}

func TestRefreshRoundTrip(t *testing.T) {
	s := newTestSigner(t)
	tok, err := Create(s, Claims{JTI: "c1"}, false)
	if err != nil {
		t.Fatal(err)
	}
	v, err := Verify(tok, ES256, &s.priv.PublicKey)
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if v.Claims.JTI != "c1" || v.JWK != nil {
		t.Fatalf("verified = %+v", v)
	}
}

func TestVerifyWrongKey(t *testing.T) {
	s, other := newTestSigner(t), newTestSigner(t)
	tok, _ := Create(s, Claims{JTI: "c1"}, false)
	if _, err := Verify(tok, ES256, &other.priv.PublicKey); !errors.Is(err, ErrSignature) {
		t.Fatalf("err = %v, want ErrSignature", err)
	}
}

func TestRejections(t *testing.T) {
	s := newTestSigner(t)
	pub := &s.priv.PublicKey
	jwk := s.PublicJWK()
	jwkJSON := `{"kty":"EC","crv":"P-256","x":"` + jwk.X + `","y":"` + jwk.Y + `"}`
	cases := []struct {
		name  string
		token string
		want  error
	}{
		{"alg none", craft(t, `{"alg":"none","typ":"dbsc+jwt"}`, `{"jti":"c"}`, nil), ErrAlgNone},
		{"alg mismatch", craft(t, `{"alg":"ES384","typ":"dbsc+jwt"}`, `{"jti":"c"}`, s), ErrAlgMismatch},
		{"wrong typ", craft(t, `{"alg":"ES256","typ":"JWT"}`, `{"jti":"c"}`, s), ErrBadType},
		{"missing typ", craft(t, `{"alg":"ES256"}`, `{"jti":"c"}`, s), ErrBadType},
		{"duplicate header key", craft(t, `{"alg":"ES256","alg":"ES256","typ":"dbsc+jwt"}`, `{"jti":"c"}`, s), ErrMalformed},
		{"duplicate jti", craft(t, `{"alg":"ES256","typ":"dbsc+jwt"}`, `{"jti":"c","jti":"d"}`, s), ErrMalformed},
		{"jti not string", craft(t, `{"alg":"ES256","typ":"dbsc+jwt"}`, `{"jti":5}`, s), ErrMalformed},
		{"jti missing", craft(t, `{"alg":"ES256","typ":"dbsc+jwt"}`, `{}`, s), ErrMalformed},
		{"jwk on refresh", craft(t, `{"alg":"ES256","typ":"dbsc+jwt","jwk":`+jwkJSON+`}`, `{"jti":"c"}`, s), ErrUnexpectedJWK},
		{"two parts", "a.b", ErrMalformed},
		{"bad base64", "!!.!!.!!", ErrMalformed},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := Verify(tc.token, ES256, pub); !errors.Is(err, tc.want) {
				t.Fatalf("Verify err = %v, want %v", err, tc.want)
			}
		})
	}
}

func TestSelfSignedRejections(t *testing.T) {
	s := newTestSigner(t)
	t.Run("alg none", func(t *testing.T) {
		tok := craft(t, `{"alg":"none","typ":"dbsc+jwt"}`, `{"jti":"c"}`, nil)
		if _, err := VerifySelfSigned(tok, []Alg{ES256, None}); !errors.Is(err, ErrAlgNone) {
			t.Fatalf("err = %v, want ErrAlgNone even when none is offered", err)
		}
	})
	t.Run("alg not offered", func(t *testing.T) {
		tok, _ := Create(s, Claims{JTI: "c"}, true)
		if _, err := VerifySelfSigned(tok, nil); !errors.Is(err, ErrAlgMismatch) {
			t.Fatalf("err = %v, want ErrAlgMismatch", err)
		}
	})
	t.Run("missing jwk", func(t *testing.T) {
		tok, _ := Create(s, Claims{JTI: "c"}, false)
		if _, err := VerifySelfSigned(tok, []Alg{ES256}); !errors.Is(err, ErrMalformed) {
			t.Fatalf("err = %v, want ErrMalformed", err)
		}
	})
	t.Run("jwk of another key", func(t *testing.T) {
		other := newTestSigner(t)
		tok, _ := Create(s, Claims{JTI: "c"}, true)
		parts := strings.Split(tok, ".")
		ojwk := other.PublicJWK()
		h := `{"alg":"ES256","typ":"dbsc+jwt","jwk":{"kty":"EC","crv":"P-256","x":"` + ojwk.X + `","y":"` + ojwk.Y + `"}}`
		forged := b64.EncodeToString([]byte(h)) + "." + parts[1] + "." + parts[2]
		if _, err := VerifySelfSigned(forged, []Alg{ES256}); !errors.Is(err, ErrSignature) {
			t.Fatalf("err = %v, want ErrSignature", err)
		}
	})
}

func TestUnverifiedJTI(t *testing.T) {
	s := newTestSigner(t)
	tok, _ := Create(s, Claims{JTI: "c9"}, false)
	jti, err := UnverifiedJTI(tok)
	if err != nil || jti != "c9" {
		t.Fatalf("UnverifiedJTI = %q, %v", jti, err)
	}
	if _, err := UnverifiedJTI("x.y"); !errors.Is(err, ErrMalformed) {
		t.Fatalf("err = %v, want ErrMalformed", err)
	}
}
