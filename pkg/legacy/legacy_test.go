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
	key := []byte("a 32-byte workspace symmetric k.")
	wrapped, err := WrapKeyRSA(&priv.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	if !CheckWrappedKeyRSA(priv, wrapped, key) {
		t.Fatal("the wrapped key doesn't check out")
	}
	if CheckWrappedKeyRSA(priv, wrapped, []byte("a different 32-byte symmetric k.")) {
		t.Fatal("accepted a different expected key")
	}
	if CheckWrappedKeyRSA(priv, wrapped, key[:31]) {
		t.Fatal("accepted an expected key of another length")
	}
	if CheckWrappedKeyRSA(priv, wrapped, nil) {
		t.Fatal("accepted an empty expected key")
	}
	if CheckWrappedKeyRSA(nil, wrapped, key) {
		t.Fatal("accepted with a nil private key")
	}
	if _, err := WrapKeyRSA(nil, key); !errors.Is(err, ErrNilKey) {
		t.Fatalf("WrapKeyRSA(nil) = %v, want ErrNilKey", err)
	}
	if CheckWrappedKeyRSA(priv, wrapped[1:], key) {
		t.Fatal("accepted a wrap of the wrong length")
	}
	tampered := append([]byte(nil), wrapped...)
	tampered[0] ^= 1
	if CheckWrappedKeyRSA(priv, tampered, key) {
		t.Fatal("accepted a tampered wrap")
	}
}

// Agents accept symmetric keys of any length (free text in their settings),
// so short keys must check out too.
func TestRSAKeyWrapShortKey(t *testing.T) {
	k, err := x509.ParsePKCS8PrivateKey(b64(t, load(t).RSA.Private))
	if err != nil {
		t.Fatal(err)
	}
	priv := k.(*rsa.PrivateKey)
	for _, key := range []string{"x", "mysecret"} {
		wrapped, err := WrapKeyRSA(&priv.PublicKey, []byte(key))
		if err != nil {
			t.Fatal(err)
		}
		if !CheckWrappedKeyRSA(priv, wrapped, []byte(key)) {
			t.Fatalf("%q: a valid wrap of a short key doesn't check out", key)
		}
		if CheckWrappedKeyRSA(priv, wrapped, []byte(key+"!")) {
			t.Fatalf("%q: accepted a longer expected key", key)
		}
	}
}

func TestPKCS7Unpad(t *testing.T) {
	block := func(tail ...byte) []byte {
		return append(bytes.Repeat([]byte{'x'}, 16-len(tail)), tail...)
	}
	valid := map[string]struct {
		in   []byte
		want int
	}{
		"one byte":   {block(1), 15},
		"four bytes": {block(4, 4, 4, 4), 12},
		"full block": {bytes.Repeat([]byte{16}, 16), 0},
	}
	for name, v := range valid {
		out, err := pkcs7Unpad(v.in, 16)
		if err != nil || len(out) != v.want {
			t.Fatalf("%s: got %d bytes, %v; want %d", name, len(out), err, v.want)
		}
	}
	invalid := map[string][]byte{
		"zero":              block(0),
		"longer than block": block(17),
		"wrong inner byte":  block(3, 4, 4, 4),
		"empty":             nil,
		"not a block":       bytes.Repeat([]byte{1}, 15),
	}
	for name, in := range invalid {
		if _, err := pkcs7Unpad(in, 16); !errors.Is(err, ErrCiphertext) {
			t.Fatalf("%s: %v, want ErrCiphertext", name, err)
		}
	}
}
