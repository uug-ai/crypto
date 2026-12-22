// Package seal encrypts messages to a recipient's public key with HPKE
// (RFC 9180).
//
// An HPKE suite is three registered numbers: the key encapsulation mechanism
// (KEM), the key derivation function (KDF) and the AEAD cipher. Messages carry
// their suite, and readers follow it, checked against a Policy. Changing the
// algorithm for new messages is a change to Policy.Write; existing messages
// stay readable while their suite is in Policy.Accept.
package seal

import (
	"crypto/hpke"
	"errors"
	"fmt"
)

// HPKE identifiers, from the IANA HPKE registry.
const (
	// KEMXWing is X-Wing: X25519 combined with ML-KEM-768. Post-quantum, and
	// still secure if ML-KEM turns out to be weak.
	KEMXWing uint16 = 0x647a
	// KEMMLKEM768 is ML-KEM-768 (FIPS 203) on its own.
	KEMMLKEM768 uint16 = 0x0041
	// KDFHKDFSHA256 is HKDF with SHA-256.
	KDFHKDFSHA256 uint16 = 0x0001
	// AEADAES256GCM is AES-256-GCM.
	AEADAES256GCM uint16 = 0x0002

	aeadExportOnly uint16 = 0xffff
)

// XWing is the recommended suite: X-Wing, HKDF-SHA256 and AES-256-GCM.
var XWing = Suite{KEM: KEMXWing, KDF: KDFHKDFSHA256, AEAD: AEADAES256GCM}

var (
	// ErrUnsupportedSuite means Go's crypto/hpke doesn't implement the suite.
	ErrUnsupportedSuite = errors.New("seal: unsupported suite")
	// ErrNotAccepted means the policy doesn't accept the suite.
	ErrNotAccepted = errors.New("seal: suite not accepted by policy")
	// ErrInvalidKey means a key doesn't match its KEM or is malformed.
	ErrInvalidKey = errors.New("seal: invalid key")
	// ErrDecrypt means the ciphertext couldn't be opened.
	ErrDecrypt = errors.New("seal: decryption failed")
)

// Suite is an HPKE ciphersuite.
type Suite struct {
	KEM  uint16 `json:"kem"`
	KDF  uint16 `json:"kdf"`
	AEAD uint16 `json:"aead"`
}

func (s Suite) String() string {
	return fmt.Sprintf("hpke(kem=0x%04x,kdf=0x%04x,aead=0x%04x)", s.KEM, s.KDF, s.AEAD)
}

func (s Suite) primitives() (hpke.KEM, hpke.KDF, hpke.AEAD, error) {
	kem, err := hpke.NewKEM(s.KEM)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("%w: %s: %v", ErrUnsupportedSuite, s, err)
	}
	kdf, err := hpke.NewKDF(s.KDF)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("%w: %s: %v", ErrUnsupportedSuite, s, err)
	}
	aead, err := hpke.NewAEAD(s.AEAD)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("%w: %s: %v", ErrUnsupportedSuite, s, err)
	}
	if s.AEAD == aeadExportOnly {
		return nil, nil, nil, fmt.Errorf("%w: %s: export-only AEAD can't encrypt", ErrUnsupportedSuite, s)
	}
	return kem, kdf, aead, nil
}

// Policy says which suite new messages use and which suites are accepted.
type Policy struct {
	// Write is the suite for new messages.
	Write Suite
	// Accept lists the suites accepted when opening. An empty list accepts
	// nothing. It should include Write.
	Accept []Suite
}

// Accepts reports whether the policy accepts the suite.
func (p Policy) Accepts(s Suite) bool {
	for _, a := range p.Accept {
		if a == s {
			return true
		}
	}
	return false
}

// PublicKey is a recipient's HPKE public key, tagged with its KEM and key ID.
// Key is the KEM's serialized public key (RFC 9180 SerializePublicKey).
type PublicKey struct {
	KEM uint16 `json:"kem"`
	ID  string `json:"kid"`
	Key []byte `json:"key"`
}

// PrivateKey is an HPKE private key, tagged with its KEM and key ID. Key is
// the KEM's serialized private key (RFC 9180 SerializePrivateKey); for X-Wing
// and ML-KEM that is a 32- or 64-byte seed.
type PrivateKey struct {
	KEM uint16 `json:"kem"`
	ID  string `json:"kid"`
	Key []byte `json:"key"`
}

// GenerateKey creates a new key pair for the KEM.
func GenerateKey(kemID uint16, keyID string) (*PrivateKey, error) {
	return newKey(kemID, keyID, func(k hpke.KEM) (hpke.PrivateKey, error) { return k.GenerateKey() })
}

// DeriveKey derives a key pair from input keying material (RFC 9180
// DeriveKeyPair). The same material always gives the same key, so keep it as
// secret as the key itself. Mostly useful for test vectors.
func DeriveKey(kemID uint16, keyID string, ikm []byte) (*PrivateKey, error) {
	return newKey(kemID, keyID, func(k hpke.KEM) (hpke.PrivateKey, error) { return k.DeriveKeyPair(ikm) })
}

func newKey(kemID uint16, keyID string, make func(hpke.KEM) (hpke.PrivateKey, error)) (*PrivateKey, error) {
	if keyID == "" {
		return nil, fmt.Errorf("%w: empty key ID", ErrInvalidKey)
	}
	kem, err := hpke.NewKEM(kemID)
	if err != nil {
		return nil, fmt.Errorf("%w: kem 0x%04x: %v", ErrUnsupportedSuite, kemID, err)
	}
	k, err := make(kem)
	if err != nil {
		return nil, err
	}
	b, err := k.Bytes()
	if err != nil {
		return nil, err
	}
	return &PrivateKey{KEM: kemID, ID: keyID, Key: b}, nil
}

func (k *PrivateKey) parse() (hpke.PrivateKey, error) {
	if k == nil {
		return nil, fmt.Errorf("%w: nil key", ErrInvalidKey)
	}
	kem, err := hpke.NewKEM(k.KEM)
	if err != nil {
		return nil, fmt.Errorf("%w: kem 0x%04x: %v", ErrUnsupportedSuite, k.KEM, err)
	}
	pk, err := kem.NewPrivateKey(k.Key)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidKey, err)
	}
	return pk, nil
}

// Public returns the matching public key.
func (k *PrivateKey) Public() (*PublicKey, error) {
	pk, err := k.parse()
	if err != nil {
		return nil, err
	}
	return &PublicKey{KEM: k.KEM, ID: k.ID, Key: pk.PublicKey().Bytes()}, nil
}

// Seal encrypts plaintext to the public key with the suite. info binds the
// ciphertext to its context: Open must be given the same info. The result is
// the encapsulated key followed by the ciphertext.
func Seal(to *PublicKey, suite Suite, info, plaintext []byte) ([]byte, error) {
	if to == nil {
		return nil, fmt.Errorf("%w: nil key", ErrInvalidKey)
	}
	if to.KEM != suite.KEM {
		return nil, fmt.Errorf("%w: key is for kem 0x%04x, suite is %s", ErrInvalidKey, to.KEM, suite)
	}
	kem, kdf, aead, err := suite.primitives()
	if err != nil {
		return nil, err
	}
	pk, err := kem.NewPublicKey(to.Key)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidKey, err)
	}
	return hpke.Seal(pk, kdf, aead, info, plaintext)
}

// Open decrypts a ciphertext made by Seal with the same suite and info.
func Open(key *PrivateKey, suite Suite, info, ciphertext []byte) ([]byte, error) {
	if key == nil {
		return nil, fmt.Errorf("%w: nil key", ErrInvalidKey)
	}
	if key.KEM != suite.KEM {
		return nil, fmt.Errorf("%w: key is for kem 0x%04x, suite is %s", ErrInvalidKey, key.KEM, suite)
	}
	_, kdf, aead, err := suite.primitives()
	if err != nil {
		return nil, err
	}
	sk, err := key.parse()
	if err != nil {
		return nil, err
	}
	pt, err := hpke.Open(sk, kdf, aead, info, ciphertext)
	if err != nil {
		return nil, ErrDecrypt
	}
	return pt, nil
}
