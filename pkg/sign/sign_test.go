package sign

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"testing"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
)

var message = []byte("pan left by 0.25")

func generate(t *testing.T, alg Algorithm, kid string) (*PrivateKey, *PublicKey) {
	t.Helper()
	priv, err := GenerateKey(alg, kid)
	if err != nil {
		t.Fatalf("GenerateKey(%s): %v", alg, err)
	}
	pub, err := priv.Public()
	if err != nil {
		t.Fatalf("Public(%s): %v", alg, err)
	}
	return priv, pub
}

func TestRoundTrip(t *testing.T) {
	for _, alg := range []Algorithm{Ed25519, MLDSA65, MLDSA65Ed25519} {
		t.Run(string(alg), func(t *testing.T) {
			priv, pub := generate(t, alg, "k1")
			sig, err := priv.Sign(message)
			if err != nil {
				t.Fatal(err)
			}
			if sig.Alg != alg || sig.KeyID != "k1" {
				t.Fatalf("signature tagged %s/%q", sig.Alg, sig.KeyID)
			}
			if err := pub.Verify(message, sig); err != nil {
				t.Fatalf("Verify: %v", err)
			}
			if err := pub.Verify([]byte("pan right by 0.25"), sig); !errors.Is(err, ErrInvalidSignature) {
				t.Fatalf("Verify(other message) = %v, want ErrInvalidSignature", err)
			}
			bad := sig
			bad.Value = append([]byte(nil), sig.Value...)
			bad.Value[len(bad.Value)-1] ^= 1
			if err := pub.Verify(message, bad); !errors.Is(err, ErrInvalidSignature) {
				t.Fatalf("Verify(flipped bit) = %v, want ErrInvalidSignature", err)
			}
		})
	}
}

func TestKeyJSONRoundTrip(t *testing.T) {
	priv, _ := generate(t, MLDSA65Ed25519, "hub-2027-01")
	b, err := json.Marshal(priv)
	if err != nil {
		t.Fatal(err)
	}
	var back PrivateKey
	if err := json.Unmarshal(b, &back); err != nil {
		t.Fatal(err)
	}
	sig, err := back.Sign(message)
	if err != nil {
		t.Fatal(err)
	}
	pub, _ := priv.Public()
	if err := pub.Verify(message, sig); err != nil {
		t.Fatalf("key restored from JSON signs differently: %v", err)
	}
}

func TestRSACantBeGenerated(t *testing.T) {
	if _, err := GenerateKey(RSAPKCS1v15SHA256, "k"); !errors.Is(err, ErrUnknownAlgorithm) {
		t.Fatalf("GenerateKey(rsa) = %v, want ErrUnknownAlgorithm", err)
	}
}

func TestUnknownAlgorithm(t *testing.T) {
	if _, err := GenerateKey("dsa-1024", "k"); !errors.Is(err, ErrUnknownAlgorithm) {
		t.Fatalf("GenerateKey(dsa-1024) = %v, want ErrUnknownAlgorithm", err)
	}
	pub := &PublicKey{Alg: "dsa-1024", ID: "k", Key: []byte{1}}
	if err := pub.Verify(message, Signature{Alg: "dsa-1024", KeyID: "k"}); !errors.Is(err, ErrUnknownAlgorithm) {
		t.Fatalf("Verify(dsa-1024) = %v, want ErrUnknownAlgorithm", err)
	}
}

func TestKeySetPolicy(t *testing.T) {
	edPriv, edPub := generate(t, Ed25519, "ed")
	pqPriv, pqPub := generate(t, MLDSA65Ed25519, "pq")
	set, err := NewKeySet(edPub, pqPub)
	if err != nil {
		t.Fatal(err)
	}
	pqOnly := Policy{Accept: []Algorithm{MLDSA65Ed25519}}

	pqSig, _ := pqPriv.Sign(message)
	if err := set.Verify(pqOnly, message, pqSig); err != nil {
		t.Fatalf("accepted algorithm: %v", err)
	}
	edSig, _ := edPriv.Sign(message)
	if err := set.Verify(pqOnly, message, edSig); !errors.Is(err, ErrNotAccepted) {
		t.Fatalf("ed25519 under a post-quantum-only policy = %v, want ErrNotAccepted", err)
	}
	unknown := pqSig
	unknown.KeyID = "someone-else"
	if err := set.Verify(pqOnly, message, unknown); !errors.Is(err, ErrUnknownKey) {
		t.Fatalf("unknown key = %v, want ErrUnknownKey", err)
	}
	var nilSet *KeySet
	if err := nilSet.Verify(pqOnly, message, pqSig); !errors.Is(err, ErrUnknownKey) {
		t.Fatalf("nil key set = %v, want ErrUnknownKey", err)
	}
}

// A signature can't claim another algorithm than its key's, for example to
// get past a policy that accepts that other algorithm.
func TestAlgorithmMustMatchKey(t *testing.T) {
	edPriv, edPub := generate(t, Ed25519, "k")
	set, _ := NewKeySet(edPub)
	sig, _ := edPriv.Sign(message)
	sig.Alg = MLDSA65Ed25519
	both := Policy{Accept: []Algorithm{Ed25519, MLDSA65Ed25519}}
	if err := set.Verify(both, message, sig); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("relabelled signature = %v, want ErrInvalidSignature", err)
	}
}

func TestNewKeySetRejectsDuplicates(t *testing.T) {
	_, a := generate(t, Ed25519, "same")
	_, b := generate(t, Ed25519, "same")
	if _, err := NewKeySet(a, b); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("duplicate key IDs = %v, want ErrInvalidKey", err)
	}
}

// The ML-DSA half of a composite signature can't be passed off as a plain
// ml-dsa-65 signature, and the composite fails if either half is wrong.
func TestCompositeParts(t *testing.T) {
	priv, pub := generate(t, MLDSA65Ed25519, "c")
	sig, _ := priv.Sign(message)

	mldsaPart := sig.Value[:mldsa65.SignatureSize]
	plain := &PublicKey{Alg: MLDSA65, ID: "c", Key: pub.Key[:mldsa65.PublicKeySize]}
	if err := plain.Verify(message, Signature{Alg: MLDSA65, KeyID: "c", Value: mldsaPart}); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("composite half as plain ml-dsa-65 = %v, want ErrInvalidSignature", err)
	}
	for _, i := range []int{0, mldsa65.SignatureSize} { // first byte of each half
		bad := sig
		bad.Value = append([]byte(nil), sig.Value...)
		bad.Value[i] ^= 1
		if err := pub.Verify(message, bad); !errors.Is(err, ErrInvalidSignature) {
			t.Fatalf("flipped byte %d = %v, want ErrInvalidSignature", i, err)
		}
	}
}

// opensslVectors are generated by testdata/gen_openssl_vectors.py.
type opensslVector struct {
	Seed      string `json:"seed"`
	Private   string `json:"private"`
	Public    string `json:"public"`
	Message   string `json:"message"`
	Signature string `json:"signature"`
}

func loadVectors(t *testing.T) map[string]opensslVector {
	t.Helper()
	b, err := os.ReadFile("../../testdata/openssl_vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(b, &raw); err != nil {
		t.Fatal(err)
	}
	out := map[string]opensslVector{}
	for _, k := range []string{"ml-dsa-65", "ed25519", "rsa-pkcs1v15-sha256"} {
		var v opensslVector
		if err := json.Unmarshal(raw[k], &v); err != nil {
			t.Fatal(err)
		}
		out[k] = v
	}
	return out
}

func b64(t *testing.T, s string) []byte {
	t.Helper()
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// Keys derived from OpenSSL's seeds must match OpenSSL's public keys, and
// OpenSSL's signatures must verify.
func TestOpenSSLVectors(t *testing.T) {
	vectors := loadVectors(t)
	for _, alg := range []Algorithm{MLDSA65, Ed25519} {
		t.Run(string(alg), func(t *testing.T) {
			v := vectors[string(alg)]
			priv := &PrivateKey{Alg: alg, ID: "openssl", Key: b64(t, v.Seed)}
			pub, err := priv.Public()
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(pub.Key, b64(t, v.Public)) {
				t.Fatal("public key derived from OpenSSL's seed differs from OpenSSL's public key")
			}
			sig := Signature{Alg: alg, KeyID: "openssl", Value: b64(t, v.Signature)}
			if err := pub.Verify(b64(t, v.Message), sig); err != nil {
				t.Fatalf("OpenSSL signature: %v", err)
			}
		})
	}
	t.Run("rsa-pkcs1v15-sha256", func(t *testing.T) {
		v := vectors["rsa-pkcs1v15-sha256"]
		pub := &PublicKey{Alg: RSAPKCS1v15SHA256, ID: "openssl", Key: b64(t, v.Public)}
		if err := pub.Verify(b64(t, v.Message), Signature{Alg: RSAPKCS1v15SHA256, KeyID: "openssl", Value: b64(t, v.Signature)}); err != nil {
			t.Fatalf("OpenSSL signature: %v", err)
		}
		priv := &PrivateKey{Alg: RSAPKCS1v15SHA256, ID: "openssl", Key: b64(t, v.Private)}
		derived, err := priv.Public()
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(derived.Key, pub.Key) {
			t.Fatal("public key derived from OpenSSL's private key differs")
		}
		// PKCS #1 v1.5 signatures are deterministic: ours must equal OpenSSL's.
		sig, err := priv.Sign(b64(t, v.Message))
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(sig.Value, b64(t, v.Signature)) {
			t.Fatal("RSA signature differs from OpenSSL's")
		}
	})
}
