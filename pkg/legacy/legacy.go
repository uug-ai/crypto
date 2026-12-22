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
	"errors"
)

// saltHeader starts every CryptoJS / OpenSSL salted ciphertext.
const saltHeader = "Salted__"

// ErrCiphertext means a legacy ciphertext is malformed or doesn't decrypt.
var ErrCiphertext = errors.New("legacy: invalid ciphertext")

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

func pkcs7Unpad(b []byte, size int) ([]byte, error) {
	if len(b) == 0 || len(b)%size != 0 {
		return nil, ErrCiphertext
	}
	n := int(b[len(b)-1])
	if n == 0 || n > size {
		return nil, ErrCiphertext
	}
	for _, p := range b[len(b)-n:] {
		if int(p) != n {
			return nil, ErrCiphertext
		}
	}
	return b[:len(b)-n], nil
}

// WrapKeyRSA encrypts a key with RSA PKCS #1 v1.5, as the Hub frontend does
// for the symmetric key it sends with encrypted MQTT messages.
//
// Deprecated: for agents that don't support package envelope yet.
func WrapKeyRSA(pub *rsa.PublicKey, key []byte) ([]byte, error) {
	return rsa.EncryptPKCS1v15(rand.Reader, pub, key) //nolint:staticcheck // legacy format
}

// UnwrapKeyRSA decrypts a key wrapped by WrapKeyRSA. Don't reveal why it
// failed to whoever sent the message.
//
// Deprecated: for agents that don't support package envelope yet.
func UnwrapKeyRSA(priv *rsa.PrivateKey, wrapped []byte) ([]byte, error) {
	out, err := rsa.DecryptPKCS1v15(nil, priv, wrapped) //nolint:staticcheck // legacy format
	if err != nil {
		return nil, ErrCiphertext
	}
	return out, nil
}
