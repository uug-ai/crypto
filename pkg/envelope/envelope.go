// Package envelope is the versioned message format that combines encryption
// (package seal) with an optional sender signature (package sign).
//
// An envelope names everything needed to read it: the format version, the
// HPKE suite, the recipient's key ID, and the signature's algorithm and key
// ID. Configuration only decides what new envelopes are written with (the
// seal.Policy Write suite and the Signer) and what is accepted when opening
// (the policies). It never decides how an existing envelope is read.
//
// Every envelope is bound to a context string, such as
// "kerberos/mqtt/command/v1". An envelope sealed for one context doesn't open
// in another, so a message can't be replayed into a different protocol.
// Replay within the same context (sending the same envelope twice) is not
// prevented here: include a timestamp or nonce in the plaintext and check it.
package envelope

import (
	"encoding/binary"
	"errors"
	"fmt"

	"github.com/uug-ai/crypto/pkg/seal"
	"github.com/uug-ai/crypto/pkg/sign"
)

// Version is the envelope format version this package writes and reads.
const Version = 1

// label is the domain separator for everything an envelope derives or signs.
const label = "uug-ai/crypto/envelope/v1"

var (
	// ErrVersion means the envelope's format version isn't supported.
	ErrVersion = errors.New("envelope: unsupported version")
	// ErrContext means the context string is empty or too long.
	ErrContext = errors.New("envelope: invalid context")
	// ErrWrongKey means the envelope was sealed to another key.
	ErrWrongKey = errors.New("envelope: sealed to another key")
	// ErrSignatureRequired means the envelope has no signature, but one is required.
	ErrSignatureRequired = errors.New("envelope: signature required")
)

// Envelope is an encrypted, optionally signed message. Its JSON form is the
// wire format; byte fields are base64-encoded.
type Envelope struct {
	Version    int             `json:"v"`
	KEM        uint16          `json:"kem"`
	KDF        uint16          `json:"kdf"`
	AEAD       uint16          `json:"aead"`
	KeyID      string          `json:"kid"`
	Ciphertext []byte          `json:"ct"`
	Signature  *sign.Signature `json:"sig,omitempty"`
}

// Suite returns the envelope's HPKE suite.
func (e *Envelope) Suite() seal.Suite { return seal.Suite{KEM: e.KEM, KDF: e.KDF, AEAD: e.AEAD} }

// SealOptions configures Seal.
type SealOptions struct {
	// Context binds the envelope to its use, for example
	// "kerberos/mqtt/command/v1". Required, at most 255 bytes.
	Context string
	// To is the recipient's public key.
	To *seal.PublicKey
	// Suites decides the suite: new envelopes use Suites.Write.
	Suites seal.Policy
	// Signer signs the envelope as its sender. Optional, but without it the
	// recipient can't tell who sent the message: anyone with the recipient's
	// public key can seal to it.
	Signer sign.Signer
}

// Seal encrypts plaintext into a new envelope, and signs it if a Signer is set.
func Seal(o SealOptions, plaintext []byte) (*Envelope, error) {
	if o.To == nil {
		return nil, fmt.Errorf("%w: no recipient", seal.ErrInvalidKey)
	}
	e := &Envelope{
		Version: Version,
		KEM:     o.Suites.Write.KEM,
		KDF:     o.Suites.Write.KDF,
		AEAD:    o.Suites.Write.AEAD,
		KeyID:   o.To.ID,
	}
	info, err := header(o.Context, e)
	if err != nil {
		return nil, err
	}
	ct, err := seal.Seal(o.To, e.Suite(), info, plaintext)
	if err != nil {
		return nil, err
	}
	e.Ciphertext = ct
	if o.Signer != nil {
		msg, err := signedBytes(info, e, o.Signer.Algorithm(), o.Signer.KeyID())
		if err != nil {
			return nil, err
		}
		sig, err := o.Signer.Sign(msg)
		if err != nil {
			return nil, err
		}
		e.Signature = &sig
	}
	return e, nil
}

// OpenOptions configures Open.
type OpenOptions struct {
	// Context must equal the context the envelope was sealed with.
	Context string
	// Key is the recipient's private key.
	Key *seal.PrivateKey
	// Suites lists the accepted suites (Suites.Accept).
	Suites seal.Policy
	// Signatures lists the accepted signature algorithms.
	Signatures sign.Policy
	// Signers holds the trusted sender keys. If set, a signature on the
	// envelope must verify against one of them.
	Signers *sign.KeySet
	// RequireSignature rejects envelopes without a valid signature from Signers.
	RequireSignature bool
}

// Open checks and decrypts an envelope. It checks, in order: the version,
// that the suite is accepted, that the envelope is for Key, and the signature
// (when Signers is set or one is required). Only then does it decrypt.
func Open(e *Envelope, o OpenOptions) ([]byte, error) {
	if e.Version != Version {
		return nil, fmt.Errorf("%w: %d", ErrVersion, e.Version)
	}
	if !o.Suites.Accepts(e.Suite()) {
		return nil, fmt.Errorf("%w: %s", seal.ErrNotAccepted, e.Suite())
	}
	if o.Key == nil || e.KeyID != o.Key.ID {
		return nil, fmt.Errorf("%w: %q", ErrWrongKey, e.KeyID)
	}
	info, err := header(o.Context, e)
	if err != nil {
		return nil, err
	}
	switch {
	case e.Signature == nil && o.RequireSignature:
		return nil, ErrSignatureRequired
	case e.Signature != nil && (o.Signers != nil || o.RequireSignature):
		sig := *e.Signature
		msg, err := signedBytes(info, e, sig.Alg, sig.KeyID)
		if err != nil {
			return nil, err
		}
		if err := o.Signers.Verify(o.Signatures, msg, sig); err != nil {
			return nil, err
		}
	}
	return seal.Open(o.Key, e.Suite(), info, e.Ciphertext)
}

// header encodes the context and the envelope's header fields. It is the HPKE
// info, so the ciphertext only opens with the same context, version, suite and
// recipient key ID.
func header(context string, e *Envelope) ([]byte, error) {
	if context == "" || len(context) > 255 {
		return nil, ErrContext
	}
	if len(e.KeyID) > 255 {
		return nil, fmt.Errorf("%w: key ID longer than 255 bytes", seal.ErrInvalidKey)
	}
	b := make([]byte, 0, len(label)+len(context)+len(e.KeyID)+16)
	b = append(b, label...)
	b = append(b, 0)
	b = appendString8(b, context)
	b = binary.BigEndian.AppendUint16(b, uint16(e.Version))
	b = binary.BigEndian.AppendUint16(b, e.KEM)
	b = binary.BigEndian.AppendUint16(b, e.KDF)
	b = binary.BigEndian.AppendUint16(b, e.AEAD)
	b = appendString8(b, e.KeyID)
	return b, nil
}

// signedBytes is what the sender signs: the header, the ciphertext, and the
// signature's own algorithm and key ID.
func signedBytes(header []byte, e *Envelope, alg sign.Algorithm, keyID string) ([]byte, error) {
	if len(alg) > 255 || len(keyID) > 255 {
		return nil, fmt.Errorf("%w: algorithm or key ID longer than 255 bytes", sign.ErrInvalidSignature)
	}
	if uint64(len(e.Ciphertext)) > 1<<32-1 {
		return nil, fmt.Errorf("envelope: ciphertext too large")
	}
	b := make([]byte, 0, len(header)+len(e.Ciphertext)+len(alg)+len(keyID)+8)
	b = append(b, header...)
	b = binary.BigEndian.AppendUint32(b, uint32(len(e.Ciphertext)))
	b = append(b, e.Ciphertext...)
	b = appendString8(b, string(alg))
	b = appendString8(b, keyID)
	return b, nil
}

func appendString8(b []byte, s string) []byte {
	b = append(b, byte(len(s)))
	return append(b, s...)
}
