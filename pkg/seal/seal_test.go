package seal

import (
	"bytes"
	"encoding/json"
	"errors"
	"testing"
)

var (
	info      = []byte("test context")
	plaintext = []byte(`{"action":"ptz","pan":-0.25}`)
)

func keyPair(t *testing.T, kem uint16, kid string) (*PrivateKey, *PublicKey) {
	t.Helper()
	priv, err := GenerateKey(kem, kid)
	if err != nil {
		t.Fatalf("GenerateKey(0x%04x): %v", kem, err)
	}
	pub, err := priv.Public()
	if err != nil {
		t.Fatal(err)
	}
	return priv, pub
}

func TestRoundTrip(t *testing.T) {
	mlkem := Suite{KEM: KEMMLKEM768, KDF: KDFHKDFSHA256, AEAD: AEADAES256GCM}
	for _, s := range []Suite{XWing, mlkem} {
		t.Run(s.String(), func(t *testing.T) {
			priv, pub := keyPair(t, s.KEM, "agent-1")
			ct, err := Seal(pub, s, info, plaintext)
			if err != nil {
				t.Fatal(err)
			}
			pt, err := Open(priv, s, info, ct)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(pt, plaintext) {
				t.Fatalf("got %q", pt)
			}
		})
	}
}

func TestOpenFailures(t *testing.T) {
	priv, pub := keyPair(t, KEMXWing, "agent-1")
	ct, err := Seal(pub, XWing, info, plaintext)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Open(priv, XWing, []byte("other context"), ct); !errors.Is(err, ErrDecrypt) {
		t.Fatalf("other info = %v, want ErrDecrypt", err)
	}
	bad := append([]byte(nil), ct...)
	bad[len(bad)-1] ^= 1
	if _, err := Open(priv, XWing, info, bad); !errors.Is(err, ErrDecrypt) {
		t.Fatalf("flipped bit = %v, want ErrDecrypt", err)
	}
	other, _ := keyPair(t, KEMXWing, "agent-2")
	if _, err := Open(other, XWing, info, ct); !errors.Is(err, ErrDecrypt) {
		t.Fatalf("other key = %v, want ErrDecrypt", err)
	}
	chacha := Suite{KEM: KEMXWing, KDF: KDFHKDFSHA256, AEAD: 0x0003}
	if _, err := Open(priv, chacha, info, ct); !errors.Is(err, ErrDecrypt) {
		t.Fatalf("other AEAD = %v, want ErrDecrypt", err)
	}
}

func TestKEMMismatch(t *testing.T) {
	_, pub := keyPair(t, KEMMLKEM768, "k")
	if _, err := Seal(pub, XWing, info, plaintext); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("ML-KEM key with X-Wing suite = %v, want ErrInvalidKey", err)
	}
}

func TestUnsupportedSuite(t *testing.T) {
	if _, err := GenerateKey(0x7777, "k"); !errors.Is(err, ErrUnsupportedSuite) {
		t.Fatalf("unknown KEM = %v, want ErrUnsupportedSuite", err)
	}
	_, pub := keyPair(t, KEMXWing, "k")
	exportOnly := Suite{KEM: KEMXWing, KDF: KDFHKDFSHA256, AEAD: aeadExportOnly}
	if _, err := Seal(pub, exportOnly, info, plaintext); !errors.Is(err, ErrUnsupportedSuite) {
		t.Fatalf("export-only AEAD = %v, want ErrUnsupportedSuite", err)
	}
}

func TestPolicy(t *testing.T) {
	p := Policy{Write: XWing, Accept: []Suite{XWing}}
	if !p.Accepts(XWing) {
		t.Fatal("policy doesn't accept its own suite")
	}
	if p.Accepts(Suite{KEM: KEMMLKEM768, KDF: KDFHKDFSHA256, AEAD: AEADAES256GCM}) {
		t.Fatal("policy accepts a suite it doesn't list")
	}
	if (Policy{}).Accepts(XWing) {
		t.Fatal("empty policy accepts a suite")
	}
}

func TestDeriveKeyIsDeterministic(t *testing.T) {
	ikm := bytes.Repeat([]byte{7}, 32)
	a, err := DeriveKey(KEMXWing, "k", ikm)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := DeriveKey(KEMXWing, "k", ikm)
	if !bytes.Equal(a.Key, b.Key) {
		t.Fatal("same input keying material gave different keys")
	}
}

func TestKeyJSONRoundTrip(t *testing.T) {
	priv, pub := keyPair(t, KEMXWing, "agent-1")
	b, err := json.Marshal(priv)
	if err != nil {
		t.Fatal(err)
	}
	var back PrivateKey
	if err := json.Unmarshal(b, &back); err != nil {
		t.Fatal(err)
	}
	ct, _ := Seal(pub, XWing, info, plaintext)
	if _, err := Open(&back, XWing, info, ct); err != nil {
		t.Fatalf("key restored from JSON: %v", err)
	}
}
