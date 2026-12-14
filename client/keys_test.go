package client

import (
	"testing"

	"github.com/genie-ru/dbsc/protocol/proof"
)

func TestSoftwareKeysAreFreshAndSign(t *testing.T) {
	ks := SoftwareKeyStore{}
	a, err := ks.Generate(proof.ES256)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := ks.Generate(proof.ES256)
	if a.PublicJWK() == b.PublicJWK() {
		t.Fatal("two sessions got the same key (前提 P1)")
	}
	tok, err := proof.Create(a, proof.Claims{JTI: "c"}, true)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := proof.VerifySelfSigned(tok, []proof.Alg{proof.ES256}); err != nil {
		t.Fatalf("proof from software key does not verify: %v", err)
	}
}

func TestSoftwareKeyRejectsUnsupportedAlg(t *testing.T) {
	if _, err := (SoftwareKeyStore{}).Generate("RS256"); err == nil {
		t.Fatal("RS256 key generated")
	}
	if _, err := (SoftwareKeyStore{}).Generate(proof.None); err == nil {
		t.Fatal("none key generated")
	}
}

func TestDestroyedKeyCannotSign(t *testing.T) {
	k, _ := SoftwareKeyStore{}.Generate(proof.ES256)
	k.Destroy()
	if _, err := k.Sign([]byte("x")); err == nil {
		t.Fatal("destroyed key signed")
	}
}
