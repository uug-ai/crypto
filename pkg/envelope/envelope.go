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
	// ErrNilEnvelope means Open was given a nil envelope.
	ErrNilEnvelope = errors.New("envelope: nil envelope")
)

// Envelope is an encrypted, optionally signed message. Its JSON form is the
// wire format; byte fields are base64-encoded.
type Envelope struct {
	Version    int    `json:"v"`
	KEM        uint16 `json:"kem"`
	KDF        uint16 `json:"kdf"`
	AEAD       uint16 `json:"aead"`
	KeyID      string `json:"kid"`
	Ciphertext []byte `json:"ct"`
	// Signature is the sender's signature. It is only verified by Open when
	// OpenOptions.Signers is set or RequireSignature is true. Otherwise anyone
	// could have written it: don't use it to identify or log the sender.
	Signature *sign.Signature `json:"sig,omitempty"`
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
	if o.To == nil || o.To.ID == "" {
		return nil, fmt.Errorf("%w: recipient key without an ID", seal.ErrInvalidKey)
	}
	if o.Suites.Write == (seal.Suite{}) {
		return nil, fmt.Errorf("%w: no write suite set (SealOptions.Suites.Write)", seal.ErrUnsupportedSuite)
	}
	e := &Envelope{
		Version: Version,
		KEM:     o.Suites.Write.KEM,
		KDF:     o.Suites.Write.KDF,
		AEAD:    o.Suites.Write.AEAD,
		KeyID:   o.To.ID,
	}
	var signerAlg sign.Algorithm
	var signerID string
	if o.Signer != nil {
		// A nil *sign.PrivateKey in the interface has an empty ID, so a
		// signing key that failed to load fails here instead of panicking.
		signerAlg, signerID = o.Signer.Algorithm(), o.Signer.KeyID()
		if signerID == "" {
			return nil, fmt.Errorf("%w: nil signer or signer key without an ID", sign.ErrInvalidKey)
		}
	}
	info, err := header(o.Context, e, signerAlg, signerID)
	if err != nil {
		return nil, err
	}
	ct, err := seal.Seal(o.To, e.Suite(), info, plaintext)
	if err != nil {
		return nil, err
	}
	e.Ciphertext = ct
	if o.Signer != nil {
		msg, err := signedBytes(info, e)
		if err != nil {
			return nil, err
		}
		sig, err := o.Signer.Sign(msg)
		if err != nil {
			return nil, err
		}
		// The ciphertext is bound to the signer the Signer reported. A
		// signature tagged otherwise would make an envelope no one can open.
		if sig.Alg != signerAlg || sig.KeyID != signerID {
			return nil, fmt.Errorf("%w: signer reported %s/%q but signed as %s/%q", sign.ErrInvalidSignature, signerAlg, signerID, sig.Alg, sig.KeyID)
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
	// Signers holds the trusted sender keys. When set, every envelope must
	// carry a signature that verifies against one of them: unsigned envelopes
	// are rejected. When nil, signatures aren't checked, so anyone who has the
	// recipient's public key can send an envelope that opens.
	Signers *sign.KeySet
	// RequireSignature rejects unsigned envelopes even when Signers is nil.
	// Set it wherever a sender must be known, so a missing key set fails
	// closed instead of turning signature checks off.
	RequireSignature bool
}

// Open checks and decrypts an envelope. It checks, in order: the version,
// that the suite is accepted, that the envelope is for Key, and the signature
// (required when Signers is set or RequireSignature is true). Only then does
// it decrypt.
//
// With neither Signers nor RequireSignature, Open doesn't check e.Signature:
// it decrypts as long as the signer named in it matches the one the envelope
// was sealed with, which anyone can arrange. Don't treat e.Signature as the
// sender in that mode.
func Open(e *Envelope, o OpenOptions) ([]byte, error) {
	if e == nil {
		return nil, ErrNilEnvelope
	}
	if e.Version != Version {
		return nil, fmt.Errorf("%w: %d", ErrVersion, e.Version)
	}
	if !o.Suites.Accepts(e.Suite()) {
		return nil, fmt.Errorf("%w: %s", seal.ErrNotAccepted, e.Suite())
	}
	if o.Key == nil || o.Key.ID == "" {
		return nil, fmt.Errorf("%w: recipient key without an ID", seal.ErrInvalidKey)
	}
	if e.KeyID != o.Key.ID {
		return nil, fmt.Errorf("%w: %q", ErrWrongKey, e.KeyID)
	}
	required := o.Signers != nil || o.RequireSignature
	var signerAlg sign.Algorithm
	var signerID string
	if e.Signature != nil {
		signerAlg, signerID = e.Signature.Alg, e.Signature.KeyID
	}
	info, err := header(o.Context, e, signerAlg, signerID)
	if err != nil {
		return nil, err
	}
	switch {
	case e.Signature == nil && required:
		return nil, ErrSignatureRequired
	case e.Signature != nil && required:
		msg, err := signedBytes(info, e)
		if err != nil {
			return nil, err
		}
		if err := o.Signers.Verify(o.Signatures, msg, *e.Signature); err != nil {
			return nil, err
		}
	}
	return seal.Open(o.Key, e.Suite(), info, e.Ciphertext)
}

// header encodes the context, the envelope's header fields and the signer's
// algorithm and key ID (empty when unsigned). It is the HPKE info, so the
// ciphertext only opens with the same context, version, suite, recipient key
// ID and signer: another signer can't strip the signature and sign the same
// ciphertext as its own, because the result no longer decrypts.
func header(context string, e *Envelope, signerAlg sign.Algorithm, signerID string) ([]byte, error) {
	if context == "" || len(context) > 255 {
		return nil, ErrContext
	}
	if len(e.KeyID) > 255 {
		return nil, fmt.Errorf("%w: key ID longer than 255 bytes", seal.ErrInvalidKey)
	}
	if len(signerAlg) > 255 || len(signerID) > 255 {
		return nil, fmt.Errorf("%w: signer algorithm or key ID longer than 255 bytes", sign.ErrInvalidSignature)
	}
	b := make([]byte, 0, len(label)+len(context)+len(e.KeyID)+len(signerAlg)+len(signerID)+16)
	b = append(b, label...)
	b = append(b, 0)
	b = appendString8(b, context)
	b = binary.BigEndian.AppendUint16(b, uint16(e.Version))
	b = binary.BigEndian.AppendUint16(b, e.KEM)
	b = binary.BigEndian.AppendUint16(b, e.KDF)
	b = binary.BigEndian.AppendUint16(b, e.AEAD)
	b = appendString8(b, e.KeyID)
	b = appendString8(b, string(signerAlg))
	b = appendString8(b, signerID)
	return b, nil
}

// signedBytes is what the sender signs: the header (which names the signer)
// and the ciphertext.
func signedBytes(header []byte, e *Envelope) ([]byte, error) {
	if uint64(len(e.Ciphertext)) > 1<<32-1 {
		return nil, fmt.Errorf("envelope: ciphertext too large")
	}
	b := make([]byte, 0, len(header)+len(e.Ciphertext)+4)
	b = append(b, header...)
	b = binary.BigEndian.AppendUint32(b, uint32(len(e.Ciphertext)))
	return append(b, e.Ciphertext...), nil
}

func appendString8(b []byte, s string) []byte {
	b = append(b, byte(len(s)))
	return append(b, s...)
}
