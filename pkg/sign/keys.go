package sign

import (
	"crypto/rand"
	"fmt"
)

// PublicKey is a verification key tagged with its algorithm and key ID. Key
// holds the encoded key:
//
//   - ed25519: the 32-byte public key
//   - ml-dsa-65: the 1,952-byte encoded public key (FIPS 204)
//   - ml-dsa-65+ed25519: the ML-DSA-65 public key followed by the Ed25519 one
//   - rsa-pkcs1v15-sha256: a DER-encoded PKIX public key
type PublicKey struct {
	Alg Algorithm `json:"alg"`
	ID  string    `json:"kid"`
	Key []byte    `json:"key"`
}

// PrivateKey is a signing key tagged with its algorithm and key ID. Key holds
// the encoded key:
//
//   - ed25519: the 32-byte seed (RFC 8032)
//   - ml-dsa-65: the 32-byte seed (FIPS 204)
//   - ml-dsa-65+ed25519: the ML-DSA-65 seed followed by the Ed25519 seed
//   - rsa-pkcs1v15-sha256: a DER-encoded PKCS #8 private key
type PrivateKey struct {
	Alg Algorithm `json:"alg"`
	ID  string    `json:"kid"`
	Key []byte    `json:"key"`
}

// scheme is one signature algorithm's implementation.
type scheme interface {
	generate() (private []byte, err error)
	public(private []byte) ([]byte, error)
	sign(private, message []byte) ([]byte, error)
	verify(public, message, sig []byte) error
}

var schemes = map[Algorithm]scheme{
	Ed25519:           ed25519Scheme{},
	MLDSA65:           mldsa65Scheme{},
	MLDSA65Ed25519:    compositeScheme{},
	RSAPKCS1v15SHA256: rsaScheme{},
}

func lookup(alg Algorithm) (scheme, error) {
	s, ok := schemes[alg]
	if !ok {
		return nil, fmt.Errorf("%w: %q", ErrUnknownAlgorithm, alg)
	}
	return s, nil
}

// GenerateKey creates a new signing key. RSA keys can't be generated here:
// RSA is only supported for existing keys.
func GenerateKey(alg Algorithm, keyID string) (*PrivateKey, error) {
	if keyID == "" {
		return nil, fmt.Errorf("%w: empty key ID", ErrInvalidKey)
	}
	s, err := lookup(alg)
	if err != nil {
		return nil, err
	}
	priv, err := s.generate()
	if err != nil {
		return nil, err
	}
	return &PrivateKey{Alg: alg, ID: keyID, Key: priv}, nil
}

// errNilKey is returned for a nil key, so a key that failed to load fails
// closed instead of panicking.
var errNilKey = fmt.Errorf("%w: nil key", ErrInvalidKey)

// Algorithm returns the key's algorithm, or "" for a nil key.
func (k *PrivateKey) Algorithm() Algorithm {
	if k == nil {
		return ""
	}
	return k.Alg
}

// KeyID returns the key's ID, or "" for a nil key.
func (k *PrivateKey) KeyID() string {
	if k == nil {
		return ""
	}
	return k.ID
}

// Public returns the matching verification key.
func (k *PrivateKey) Public() (*PublicKey, error) {
	if k == nil {
		return nil, errNilKey
	}
	s, err := lookup(k.Alg)
	if err != nil {
		return nil, err
	}
	pub, err := s.public(k.Key)
	if err != nil {
		return nil, err
	}
	return &PublicKey{Alg: k.Alg, ID: k.ID, Key: pub}, nil
}

// Sign signs the message.
func (k *PrivateKey) Sign(message []byte) (Signature, error) {
	if k == nil {
		return Signature{}, errNilKey
	}
	s, err := lookup(k.Alg)
	if err != nil {
		return Signature{}, err
	}
	v, err := s.sign(k.Key, message)
	if err != nil {
		return Signature{}, err
	}
	return Signature{Alg: k.Alg, KeyID: k.ID, Value: v}, nil
}

// Algorithm returns the key's algorithm, or "" for a nil key.
func (k *PublicKey) Algorithm() Algorithm {
	if k == nil {
		return ""
	}
	return k.Alg
}

// KeyID returns the key's ID, or "" for a nil key.
func (k *PublicKey) KeyID() string {
	if k == nil {
		return ""
	}
	return k.ID
}

// Verify checks that the signature was made by this key. On its own it
// applies no policy: use KeySet.Verify to also check the algorithm is accepted.
func (k *PublicKey) Verify(message []byte, sig Signature) error {
	if k == nil {
		return errNilKey
	}
	if sig.Alg != k.Alg || sig.KeyID != k.ID {
		return fmt.Errorf("%w: signature is %s/%q, key is %s/%q", ErrInvalidSignature, sig.Alg, sig.KeyID, k.Alg, k.ID)
	}
	s, err := lookup(k.Alg)
	if err != nil {
		return err
	}
	return s.verify(k.Key, message, sig.Value)
}

// randomBytes returns n bytes from crypto/rand.
func randomBytes(n int) ([]byte, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return nil, err
	}
	return b, nil
}
