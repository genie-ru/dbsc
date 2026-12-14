// Package proof creates and verifies DBSC proof JWTs (spec §9.10).
//
// Verification never lets the token choose its own algorithm: the caller
// passes the expected algorithm and key (DBSC notes, assumption A6), and the
// header "alg" is only compared against it.
package proof

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json/v2"
	"errors"
	"fmt"
	"math/big"
	"slices"
	"strings"
)

// Alg is a JWS algorithm name.
type Alg string

const (
	// ES256 is ECDSA P-256 with SHA-256, the only algorithm this draft supports.
	ES256 Alg = "ES256"
	// None is listed by the spec but always rejected here (assumption A6).
	None Alg = "none"
)

// Type is the required "typ" header value.
const Type = "dbsc+jwt"

var (
	ErrMalformed     = errors.New("proof: malformed")
	ErrAlgMismatch   = errors.New("proof: alg mismatch")
	ErrAlgNone       = errors.New("proof: alg none")
	ErrBadType       = errors.New("proof: typ not dbsc+jwt")
	ErrSignature     = errors.New("proof: bad signature")
	ErrUnexpectedJWK = errors.New("proof: jwk present on refresh proof")
)

// Signer signs a JWS signing input. Implementations keep the private key to themselves.
type Signer interface {
	Alg() Alg
	PublicJWK() JWK
	// Sign returns the JWS signature bytes (for ES256, the 64-byte r||s form).
	Sign(signingInput []byte) ([]byte, error)
}

// Claims are the payload claims DBSC defines.
type Claims struct {
	JTI           string
	Authorization string // empty when absent
}

// Verified is the result of a successful verification.
type Verified struct {
	Claims Claims
	JWK    *JWK // non-nil only from VerifySelfSigned
}

type header struct {
	Alg Alg    `json:"alg"`
	Typ string `json:"typ"`
	JWK *JWK   `json:"jwk,omitzero"`
}

type payload struct {
	JTI           *string `json:"jti,omitzero"`
	Authorization string  `json:"authorization,omitempty"`
}

var b64 = base64.RawURLEncoding

// Create builds a compact JWS. includeJWK is true for registration proofs and
// false for refresh proofs.
func Create(s Signer, c Claims, includeJWK bool) (string, error) {
	if c.JTI == "" {
		return "", fmt.Errorf("%w: empty jti", ErrMalformed)
	}
	h := header{Alg: s.Alg(), Typ: Type}
	if includeJWK {
		j := s.PublicJWK()
		h.JWK = &j
	}
	hb, err := json.Marshal(h)
	if err != nil {
		return "", err
	}
	jti := c.JTI
	pb, err := json.Marshal(payload{JTI: &jti, Authorization: c.Authorization})
	if err != nil {
		return "", err
	}
	input := b64.EncodeToString(hb) + "." + b64.EncodeToString(pb)
	sig, err := s.Sign([]byte(input))
	if err != nil {
		return "", err
	}
	return input + "." + b64.EncodeToString(sig), nil
}

// VerifySelfSigned verifies a registration proof with the jwk carried in its
// own header. The header alg must be one of allowed.
func VerifySelfSigned(token string, allowed []Alg) (Verified, error) {
	t, err := parse(token)
	if err != nil {
		return Verified{}, err
	}
	if err := t.checkHeader(); err != nil {
		return Verified{}, err
	}
	if !slices.Contains(allowed, t.h.Alg) {
		return Verified{}, fmt.Errorf("%w: %q not offered", ErrAlgMismatch, t.h.Alg)
	}
	if t.h.JWK == nil {
		return Verified{}, fmt.Errorf("%w: registration proof without jwk", ErrMalformed)
	}
	pub, err := t.h.JWK.PublicKey()
	if err != nil {
		return Verified{}, err
	}
	if err := t.verifySig(t.h.Alg, pub); err != nil {
		return Verified{}, err
	}
	return Verified{Claims: t.claims(), JWK: t.h.JWK}, nil
}

// Verify verifies a refresh proof with the algorithm and key stored for the
// session. The header alg must equal want and the header must not carry a jwk.
func Verify(token string, want Alg, pub *ecdsa.PublicKey) (Verified, error) {
	t, err := parse(token)
	if err != nil {
		return Verified{}, err
	}
	if err := t.checkHeader(); err != nil {
		return Verified{}, err
	}
	if t.h.Alg != want {
		return Verified{}, fmt.Errorf("%w: got %q, want %q", ErrAlgMismatch, t.h.Alg, want)
	}
	if t.h.JWK != nil {
		return Verified{}, ErrUnexpectedJWK
	}
	if err := t.verifySig(want, pub); err != nil {
		return Verified{}, err
	}
	return Verified{Claims: t.claims()}, nil
}

// UnverifiedJTI returns the jti of a structurally valid token without checking
// its signature. The server uses it to consume the challenge before verifying.
func UnverifiedJTI(token string) (string, error) {
	t, err := parse(token)
	if err != nil {
		return "", err
	}
	return *t.p.JTI, nil
}

type parsed struct {
	h     header
	p     payload
	input string
	sig   []byte
}

func parse(token string) (parsed, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return parsed{}, fmt.Errorf("%w: want 3 parts, got %d", ErrMalformed, len(parts))
	}
	hb, err1 := b64.DecodeString(parts[0])
	pb, err2 := b64.DecodeString(parts[1])
	sig, err3 := b64.DecodeString(parts[2])
	if err := errors.Join(err1, err2, err3); err != nil {
		return parsed{}, fmt.Errorf("%w: %v", ErrMalformed, err)
	}
	var t parsed
	// encoding/json/v2 rejects duplicate member names, so each claim has
	// exactly one value (assumption J).
	if err := json.Unmarshal(hb, &t.h); err != nil {
		return parsed{}, fmt.Errorf("%w: header: %v", ErrMalformed, err)
	}
	if err := json.Unmarshal(pb, &t.p); err != nil {
		return parsed{}, fmt.Errorf("%w: payload: %v", ErrMalformed, err)
	}
	if t.p.JTI == nil || *t.p.JTI == "" {
		return parsed{}, fmt.Errorf("%w: missing jti", ErrMalformed)
	}
	t.input = parts[0] + "." + parts[1]
	t.sig = sig
	return t, nil
}

func (t parsed) checkHeader() error {
	if t.h.Typ != Type {
		return fmt.Errorf("%w: %q", ErrBadType, t.h.Typ)
	}
	if t.h.Alg == None {
		return ErrAlgNone
	}
	return nil
}

func (t parsed) verifySig(alg Alg, pub *ecdsa.PublicKey) error {
	if alg != ES256 {
		return fmt.Errorf("%w: unsupported %q", ErrAlgMismatch, alg)
	}
	if !VerifyES256(pub, []byte(t.input), t.sig) {
		return ErrSignature
	}
	return nil
}

func (t parsed) claims() Claims {
	return Claims{JTI: *t.p.JTI, Authorization: t.p.Authorization}
}

// SignES256 signs input with priv and returns the 64-byte r||s signature (RFC 7518 §3.4).
func SignES256(priv *ecdsa.PrivateKey, input []byte) ([]byte, error) {
	h := sha256.Sum256(input)
	r, s, err := ecdsa.Sign(rand.Reader, priv, h[:])
	if err != nil {
		return nil, err
	}
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	return sig, nil
}

// VerifyES256 checks a 64-byte r||s signature over input.
func VerifyES256(pub *ecdsa.PublicKey, input, sig []byte) bool {
	if pub == nil || len(sig) != 64 {
		return false
	}
	h := sha256.Sum256(input)
	r := new(big.Int).SetBytes(sig[:32])
	s := new(big.Int).SetBytes(sig[32:])
	return ecdsa.Verify(pub, h[:], r, s)
}

// JWK is an RFC 7517 EC public key.
type JWK struct {
	Kty string `json:"kty"`
	Crv string `json:"crv"`
	X   string `json:"x"`
	Y   string `json:"y"`
}

// JWKFromPublicKey encodes a P-256 public key.
func JWKFromPublicKey(pub *ecdsa.PublicKey) (JWK, error) {
	b, err := pub.Bytes() // 0x04 || X || Y
	if err != nil {
		return JWK{}, err
	}
	if len(b) != 65 {
		return JWK{}, fmt.Errorf("proof: unexpected public key length %d", len(b))
	}
	return JWK{Kty: "EC", Crv: "P-256", X: b64.EncodeToString(b[1:33]), Y: b64.EncodeToString(b[33:])}, nil
}

// PublicKey decodes the JWK as a P-256 public key.
func (j JWK) PublicKey() (*ecdsa.PublicKey, error) {
	if j.Kty != "EC" || j.Crv != "P-256" {
		return nil, fmt.Errorf("%w: unsupported jwk %s/%s", ErrMalformed, j.Kty, j.Crv)
	}
	x, err1 := b64.DecodeString(j.X)
	y, err2 := b64.DecodeString(j.Y)
	if err := errors.Join(err1, err2); err != nil || len(x) != 32 || len(y) != 32 {
		return nil, fmt.Errorf("%w: bad jwk coordinates", ErrMalformed)
	}
	pub, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), append(append([]byte{4}, x...), y...))
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrMalformed, err)
	}
	return pub, nil
}
