package legacy

import (
	"bytes"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"testing"
)

type vectors struct {
	CryptoJS struct {
		Passphrase string `json:"passphrase"`
		Plaintext  string `json:"plaintext"`
		Ciphertext string `json:"ciphertext"`
	} `json:"cryptojs"`
	RSA struct {
		Private string `json:"private"`
	} `json:"rsa-pkcs1v15-sha256"`
}

func load(t *testing.T) vectors {
	t.Helper()
	b, err := os.ReadFile("../../testdata/openssl_vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var v vectors
	if err := json.Unmarshal(b, &v); err != nil {
		t.Fatal(err)
	}
	return v
}

func b64(t *testing.T, s string) []byte {
	t.Helper()
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// `openssl enc -aes-256-cbc -md md5` output must decrypt: it's the format
// CryptoJS and the agent's AesEncrypt write.
func TestDecryptOpenSSLVector(t *testing.T) {
	v := load(t).CryptoJS
	pt, err := DecryptCryptoJS(b64(t, v.Ciphertext), v.Passphrase)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(pt, b64(t, v.Plaintext)) {
		t.Fatalf("got %q", pt)
	}
}

func TestCryptoJSRoundTrip(t *testing.T) {
	for _, n := range []int{0, 1, 15, 16, 17, 1000} {
		msg := bytes.Repeat([]byte{'x'}, n)
		ct, err := EncryptCryptoJS(msg, "pass")
		if err != nil {
			t.Fatal(err)
		}
		if string(ct[:8]) != "Salted__" {
			t.Fatal("missing Salted__ header")
		}
		pt, err := DecryptCryptoJS(ct, "pass")
		if err != nil {
			t.Fatalf("%d bytes: %v", n, err)
		}
		if !bytes.Equal(pt, msg) {
			t.Fatalf("%d bytes: round trip changed the message", n)
		}
	}
}

func TestDecryptCryptoJSRejectsMalformed(t *testing.T) {
	for _, ct := range [][]byte{nil, []byte("Salted__"), []byte("Salted__12345678"), bytes.Repeat([]byte{1}, 48)} {
		if _, err := DecryptCryptoJS(ct, "pass"); !errors.Is(err, ErrCiphertext) {
			t.Fatalf("%q: %v, want ErrCiphertext", ct, err)
		}
	}
}

func TestWrongPassphrase(t *testing.T) {
	v := load(t).CryptoJS
	// CBC has no integrity check: a wrong passphrase usually fails the
	// padding check, but can also yield garbage. It never yields the message.
	pt, err := DecryptCryptoJS(b64(t, v.Ciphertext), "wrong")
	if err == nil && bytes.Equal(pt, b64(t, v.Plaintext)) {
		t.Fatal("wrong passphrase decrypted the message")
	}
}

func TestRSAKeyWrap(t *testing.T) {
	k, err := x509.ParsePKCS8PrivateKey(b64(t, load(t).RSA.Private))
	if err != nil {
		t.Fatal(err)
	}
	priv := k.(*rsa.PrivateKey)
	key := []byte("workspace symmetric key")
	wrapped, err := WrapKeyRSA(&priv.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	got, err := UnwrapKeyRSA(priv, wrapped)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, key) {
		t.Fatal("unwrapped a different key")
	}
	wrapped[0] ^= 1
	if _, err := UnwrapKeyRSA(priv, wrapped); !errors.Is(err, ErrCiphertext) {
		t.Fatalf("tampered wrap = %v, want ErrCiphertext", err)
	}
}
