// Package sign signs and verifies messages with algorithm-tagged keys.
//
// Every key and every signature names its algorithm and key ID. Verification
// follows those tags, checked against a Policy that lists the accepted
// algorithms, so the algorithm used for new signatures can change without
// breaking signatures that already exist.
package sign

import (
	"errors"
	"fmt"
)

// Algorithm identifies a signature algorithm. The values are stored with keys
// and signatures, so they never change meaning.
type Algorithm string

const (
	// Ed25519 is EdDSA over Curve25519 (RFC 8032). Classical, not post-quantum.
	Ed25519 Algorithm = "ed25519"
	// MLDSA65 is ML-DSA-65 (FIPS 204) with an empty context. Post-quantum.
	MLDSA65 Algorithm = "ml-dsa-65"
	// MLDSA65Ed25519 signs with both ML-DSA-65 and Ed25519; a signature is
	// valid only if both parts verify. Use it during the transition, as BSI and
	// ANSSI recommend: it stays secure as long as either algorithm holds.
	// The format is this module's own, not the IETF composite signature
	// format: see the README for how it is built.
	MLDSA65Ed25519 Algorithm = "ml-dsa-65+ed25519"
	// RSAPKCS1v15SHA256 is RSASSA-PKCS1-v1_5 with SHA-256, the format Kerberos
	// Agent and Hub use today. Keep it for verifying existing data; don't
	// choose it for new signatures.
	RSAPKCS1v15SHA256 Algorithm = "rsa-pkcs1v15-sha256"
)

var (
	// ErrUnknownAlgorithm means the algorithm isn't implemented by this package.
	ErrUnknownAlgorithm = errors.New("sign: unknown algorithm")
	// ErrNotAccepted means the policy doesn't accept the signature's algorithm.
	ErrNotAccepted = errors.New("sign: algorithm not accepted by policy")
	// ErrUnknownKey means no trusted key has the signature's key ID.
	ErrUnknownKey = errors.New("sign: unknown key")
	// ErrInvalidKey means a key's bytes don't match its algorithm.
	ErrInvalidKey = errors.New("sign: invalid key")
	// ErrInvalidSignature means the signature doesn't verify.
	ErrInvalidSignature = errors.New("sign: invalid signature")
)

// Signature is a signature value tagged with how it was made.
type Signature struct {
	Alg   Algorithm `json:"alg"`
	KeyID string    `json:"kid"`
	Value []byte    `json:"val"`
}

// Signer produces signatures with one key.
type Signer interface {
	Algorithm() Algorithm
	KeyID() string
	Sign(message []byte) (Signature, error)
}

// Verifier checks signatures made by one key.
type Verifier interface {
	Algorithm() Algorithm
	KeyID() string
	Verify(message []byte, sig Signature) error
}

// Policy says which signature algorithms are accepted.
type Policy struct {
	// Accept lists the accepted algorithms. An empty list accepts nothing.
	Accept []Algorithm
}

// Accepts reports whether the policy accepts the algorithm.
func (p Policy) Accepts(alg Algorithm) bool {
	for _, a := range p.Accept {
		if a == alg {
			return true
		}
	}
	return false
}

// KeySet holds the trusted verification keys, by key ID.
type KeySet struct {
	keys map[string]Verifier
}

// NewKeySet returns a key set with the given keys. Key IDs must be unique.
func NewKeySet(keys ...Verifier) (*KeySet, error) {
	s := &KeySet{keys: make(map[string]Verifier, len(keys))}
	for _, k := range keys {
		// A nil key (or a nil *PublicKey, whose KeyID is "") fails here.
		if k == nil || k.KeyID() == "" {
			return nil, fmt.Errorf("%w: nil key or empty key ID", ErrInvalidKey)
		}
		if _, dup := s.keys[k.KeyID()]; dup {
			return nil, fmt.Errorf("%w: duplicate key ID %q", ErrInvalidKey, k.KeyID())
		}
		s.keys[k.KeyID()] = k
	}
	return s, nil
}

// Verify checks a signature against the policy and the trusted keys. The key
// with the signature's ID must have the signature's algorithm, so a signature
// can't claim a weaker algorithm than its key.
func (s *KeySet) Verify(p Policy, message []byte, sig Signature) error {
	if !p.Accepts(sig.Alg) {
		return fmt.Errorf("%w: %s", ErrNotAccepted, sig.Alg)
	}
	if s == nil {
		return fmt.Errorf("%w: %q", ErrUnknownKey, sig.KeyID)
	}
	v, ok := s.keys[sig.KeyID]
	if !ok {
		return fmt.Errorf("%w: %q", ErrUnknownKey, sig.KeyID)
	}
	if v.Algorithm() != sig.Alg {
		return fmt.Errorf("%w: key %q is %s, signature claims %s", ErrInvalidSignature, sig.KeyID, v.Algorithm(), sig.Alg)
	}
	return v.Verify(message, sig)
}
