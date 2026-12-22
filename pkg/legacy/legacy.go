// Package legacy implements the encryption formats Kerberos Hub and Kerberos
// Agent use for MQTT messages today, so new code can still talk to agents
// that haven't been upgraded.
//
// Don't use it for new data. The formats predate this module and have known
// weaknesses:
//
//   - The CryptoJS / OpenSSL "Salted__" format derives the AES key with a
//     single round of MD5 (EVP_BytesToKey) and uses AES-256-CBC without an
//     integrity check.
//   - The RSA key wrap uses PKCS #1 v1.5 encryption, which isn't
//     post-quantum and is open to padding-oracle attacks if errors leak.
//
// Use package envelope for new messages.
package legacy

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/md5"
	"crypto/rand"
	"crypto/rsa"
	"crypto/subtle"
	"errors"
)

// saltHeader starts every CryptoJS / OpenSSL salted ciphertext.
const saltHeader = "Salted__"

var (
	// ErrCiphertext means a legacy ciphertext is malformed or doesn't decrypt.
	ErrCiphertext = errors.New("legacy: invalid ciphertext")
	// ErrNilKey means a nil RSA key was passed, for example one that failed
	// to parse.
	ErrNilKey = errors.New("legacy: nil key")
)

// EncryptCryptoJS encrypts with a passphrase in the format of CryptoJS
// AES.encrypt(message, passphrase) and `openssl enc -aes-256-cbc -md md5`:
// "Salted__", an 8-byte salt, then AES-256-CBC with PKCS #7 padding.
//
// Deprecated: for agents that don't support package envelope yet.
func EncryptCryptoJS(plaintext []byte, passphrase string) ([]byte, error) {
	salt := make([]byte, 8)
	if _, err := rand.Read(salt); err != nil {
		return nil, err
	}
	key, iv := evpBytesToKey([]byte(passphrase), salt)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	padded := pkcs7Pad(plaintext, aes.BlockSize)
	out := make([]byte, 16+len(padded))
	copy(out, saltHeader)
	copy(out[8:16], salt)
	cipher.NewCBCEncrypter(block, iv).CryptBlocks(out[16:], padded)
	return out, nil
}

// DecryptCryptoJS decrypts the format written by EncryptCryptoJS.
//
// The format has no integrity check, so a decryption error is a padding
// oracle: never let whoever sent the ciphertext see that decryption failed,
// through a reply, an error message, a log they can read, or a timing
// difference. The padding check itself runs in constant time.
//
// Deprecated: for agents that don't support package envelope yet.
func DecryptCryptoJS(ciphertext []byte, passphrase string) ([]byte, error) {
	if len(ciphertext) < 16+aes.BlockSize || string(ciphertext[:8]) != saltHeader || (len(ciphertext)-16)%aes.BlockSize != 0 {
		return nil, ErrCiphertext
	}
	key, iv := evpBytesToKey([]byte(passphrase), ciphertext[8:16])
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	out := make([]byte, len(ciphertext)-16)
	cipher.NewCBCDecrypter(block, iv).CryptBlocks(out, ciphertext[16:])
	return pkcs7Unpad(out, aes.BlockSize)
}

// evpBytesToKey is OpenSSL's EVP_BytesToKey with MD5 and one iteration,
// producing a 32-byte AES key and a 16-byte IV.
func evpBytesToKey(passphrase, salt []byte) (key, iv []byte) {
	var out, prev []byte
	for len(out) < 48 {
		h := md5.New()
		h.Write(prev)
		h.Write(passphrase)
		h.Write(salt)
		prev = h.Sum(nil)
		out = append(out, prev...)
	}
	return out[:32], out[32:48]
}

func pkcs7Pad(b []byte, size int) []byte {
	n := size - len(b)%size
	return append(append([]byte(nil), b...), bytes.Repeat([]byte{byte(n)}, n)...)
}

// pkcs7Unpad checks and removes PKCS #7 padding. It reads the same bytes and
// does the same work whatever the padding is, so its timing doesn't reveal
// where the padding is wrong.
func pkcs7Unpad(b []byte, size int) ([]byte, error) {
	if len(b) < size || len(b)%size != 0 {
		return nil, ErrCiphertext
	}
	n := int(b[len(b)-1])
	good := subtle.ConstantTimeLessOrEq(1, n) & subtle.ConstantTimeLessOrEq(n, size)
	for i := 1; i <= size; i++ {
		inPadding := subtle.ConstantTimeLessOrEq(i, n)
		matches := subtle.ConstantTimeByteEq(b[len(b)-i], byte(n))
		good &= subtle.ConstantTimeSelect(inPadding, matches, 1)
	}
	if good != 1 {
		return nil, ErrCiphertext
	}
	return b[:len(b)-n], nil
}

// WrapKeyRSA encrypts a key with RSA PKCS #1 v1.5, as the Hub frontend does
// for the symmetric key it sends with encrypted MQTT messages.
//
// Deprecated: for agents that don't support package envelope yet.
func WrapKeyRSA(pub *rsa.PublicKey, key []byte) ([]byte, error) {
	if pub == nil {
		return nil, ErrNilKey
	}
	return rsa.EncryptPKCS1v15(rand.Reader, pub, key) //nolint:staticcheck // legacy format
}

// CheckWrappedKeyRSA reports whether wrapped is the expected key wrapped by
// WrapKeyRSA. This is how agents use the wrapped key today: they already hold
// the symmetric key and only check that the message carries the same one.
//
// It doesn't return the unwrapped key, and valid and invalid padding take the
// same time (rsa.DecryptPKCS1v15SessionKey), so it can't be used as a
// Bleichenbacher padding oracle: the caller learns only whether the wrapped
// key equals expected.
//
// Any non-empty expected key works, because agents accept symmetric keys of
// any length. For an invalid wrap, a random stand-in is compared instead;
// it matches expected by chance with probability 256^-len(expected), which
// is negligible from about 4 bytes. Short keys are weak in other ways too
// (they can be guessed), so configure long ones.
//
// It returns false for a nil private key.
//
// Deprecated: for agents that don't support package envelope yet.
func CheckWrappedKeyRSA(priv *rsa.PrivateKey, wrapped, expected []byte) bool {
	if priv == nil || len(expected) == 0 {
		return false
	}
	// On invalid padding the key keeps its random value, which won't match.
	key := make([]byte, len(expected))
	if _, err := rand.Read(key); err != nil {
		return false
	}
	// An error here only means the ciphertext has the wrong length for the
	// key, which is public anyway.
	if err := rsa.DecryptPKCS1v15SessionKey(nil, priv, wrapped, key); err != nil { //nolint:staticcheck // legacy format
		return false
	}
	return subtle.ConstantTimeCompare(key, expected) == 1
}
