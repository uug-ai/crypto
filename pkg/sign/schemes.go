package sign

import (
	"crypto"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"fmt"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
)

// --- Ed25519 ---

type ed25519Scheme struct{}

func (ed25519Scheme) generate() ([]byte, error) { return randomBytes(ed25519.SeedSize) }

func (ed25519Scheme) public(priv []byte) ([]byte, error) {
	if len(priv) != ed25519.SeedSize {
		return nil, fmt.Errorf("%w: ed25519 seed must be %d bytes", ErrInvalidKey, ed25519.SeedSize)
	}
	return ed25519.NewKeyFromSeed(priv).Public().(ed25519.PublicKey), nil
}

func (ed25519Scheme) sign(priv, message []byte) ([]byte, error) {
	if len(priv) != ed25519.SeedSize {
		return nil, fmt.Errorf("%w: ed25519 seed must be %d bytes", ErrInvalidKey, ed25519.SeedSize)
	}
	return ed25519.Sign(ed25519.NewKeyFromSeed(priv), message), nil
}

func (ed25519Scheme) verify(pub, message, sig []byte) error {
	if len(pub) != ed25519.PublicKeySize {
		return fmt.Errorf("%w: ed25519 public key must be %d bytes", ErrInvalidKey, ed25519.PublicKeySize)
	}
	if !ed25519.Verify(pub, message, sig) {
		return ErrInvalidSignature
	}
	return nil
}

// --- ML-DSA-65 ---

type mldsa65Scheme struct{}

// mldsaKeys expands a FIPS 204 seed into a key pair.
func mldsaKeys(seed []byte) (*mldsa65.PublicKey, *mldsa65.PrivateKey, error) {
	if len(seed) != mldsa65.SeedSize {
		return nil, nil, fmt.Errorf("%w: ml-dsa-65 seed must be %d bytes", ErrInvalidKey, mldsa65.SeedSize)
	}
	var s [mldsa65.SeedSize]byte
	copy(s[:], seed)
	pk, sk := mldsa65.NewKeyFromSeed(&s)
	return pk, sk, nil
}

func (mldsa65Scheme) generate() ([]byte, error) { return randomBytes(mldsa65.SeedSize) }

func (mldsa65Scheme) public(priv []byte) ([]byte, error) {
	pk, _, err := mldsaKeys(priv)
	if err != nil {
		return nil, err
	}
	return pk.Bytes(), nil
}

// Plain ML-DSA-65 uses the empty FIPS 204 context, so its signatures
// interoperate with other implementations.
func (mldsa65Scheme) sign(priv, message []byte) ([]byte, error) { return mldsaSign(priv, message, nil) }

func (mldsa65Scheme) verify(pub, message, sig []byte) error {
	return mldsaVerify(pub, message, nil, sig)
}

func mldsaSign(seed, message, ctx []byte) ([]byte, error) {
	_, sk, err := mldsaKeys(seed)
	if err != nil {
		return nil, err
	}
	sig := make([]byte, mldsa65.SignatureSize)
	// Hedged signing (randomized), as FIPS 204 recommends.
	if err := mldsa65.SignTo(sk, message, ctx, true, sig); err != nil {
		return nil, err
	}
	return sig, nil
}

func mldsaVerify(pub, message, ctx, sig []byte) error {
	var pk mldsa65.PublicKey
	if err := pk.UnmarshalBinary(pub); err != nil {
		return fmt.Errorf("%w: ml-dsa-65 public key: %v", ErrInvalidKey, err)
	}
	if !mldsa65.Verify(&pk, message, ctx, sig) {
		return ErrInvalidSignature
	}
	return nil
}

// --- ML-DSA-65 + Ed25519 ---

// compositeLabel binds both parts of a composite signature to the composite
// algorithm: the ML-DSA part uses it as its FIPS 204 context, and the Ed25519
// part signs it as a prefix. Neither part can be cut out and passed off as a
// plain ml-dsa-65 or ed25519 signature.
const compositeLabel = "uug-ai/crypto ml-dsa-65+ed25519"

type compositeScheme struct{}

func splitComposite(b []byte, first, second int, what string) ([]byte, []byte, error) {
	if len(b) != first+second {
		return nil, nil, fmt.Errorf("%w: ml-dsa-65+ed25519 %s must be %d bytes", ErrInvalidKey, what, first+second)
	}
	return b[:first], b[first:], nil
}

func (compositeScheme) generate() ([]byte, error) {
	return randomBytes(mldsa65.SeedSize + ed25519.SeedSize)
}

func (compositeScheme) public(priv []byte) ([]byte, error) {
	m, e, err := splitComposite(priv, mldsa65.SeedSize, ed25519.SeedSize, "private key")
	if err != nil {
		return nil, err
	}
	mp, err := mldsa65Scheme{}.public(m)
	if err != nil {
		return nil, err
	}
	ep, err := ed25519Scheme{}.public(e)
	if err != nil {
		return nil, err
	}
	return append(mp, ep...), nil
}

func (compositeScheme) sign(priv, message []byte) ([]byte, error) {
	m, e, err := splitComposite(priv, mldsa65.SeedSize, ed25519.SeedSize, "private key")
	if err != nil {
		return nil, err
	}
	ms, err := mldsaSign(m, message, []byte(compositeLabel))
	if err != nil {
		return nil, err
	}
	es, err := ed25519Scheme{}.sign(e, compositeEd25519Message(message))
	if err != nil {
		return nil, err
	}
	return append(ms, es...), nil
}

func (compositeScheme) verify(pub, message, sig []byte) error {
	mp, ep, err := splitComposite(pub, mldsa65.PublicKeySize, ed25519.PublicKeySize, "public key")
	if err != nil {
		return err
	}
	if len(sig) != mldsa65.SignatureSize+ed25519.SignatureSize {
		return ErrInvalidSignature
	}
	// Both parts must verify.
	if err := mldsaVerify(mp, message, []byte(compositeLabel), sig[:mldsa65.SignatureSize]); err != nil {
		return err
	}
	return ed25519Scheme{}.verify(ep, compositeEd25519Message(message), sig[mldsa65.SignatureSize:])
}

func compositeEd25519Message(message []byte) []byte {
	m := make([]byte, 0, len(compositeLabel)+1+len(message))
	m = append(m, compositeLabel...)
	m = append(m, 0)
	return append(m, message...)
}

// --- RSA PKCS #1 v1.5 with SHA-256 (legacy) ---

type rsaScheme struct{}

func (rsaScheme) generate() ([]byte, error) {
	return nil, fmt.Errorf("%w: rsa-pkcs1v15-sha256 keys are supported for existing keys only", ErrUnknownAlgorithm)
}

func parseRSAPrivate(priv []byte) (*rsa.PrivateKey, error) {
	k, err := x509.ParsePKCS8PrivateKey(priv)
	if err != nil {
		return nil, fmt.Errorf("%w: rsa private key: %v", ErrInvalidKey, err)
	}
	rk, ok := k.(*rsa.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("%w: PKCS #8 key is %T, not RSA", ErrInvalidKey, k)
	}
	return rk, nil
}

func (rsaScheme) public(priv []byte) ([]byte, error) {
	rk, err := parseRSAPrivate(priv)
	if err != nil {
		return nil, err
	}
	return x509.MarshalPKIXPublicKey(&rk.PublicKey)
}

func (rsaScheme) sign(priv, message []byte) ([]byte, error) {
	rk, err := parseRSAPrivate(priv)
	if err != nil {
		return nil, err
	}
	h := sha256.Sum256(message)
	return rsa.SignPKCS1v15(nil, rk, crypto.SHA256, h[:])
}

func (rsaScheme) verify(pub, message, sig []byte) error {
	k, err := x509.ParsePKIXPublicKey(pub)
	if err != nil {
		return fmt.Errorf("%w: rsa public key: %v", ErrInvalidKey, err)
	}
	rk, ok := k.(*rsa.PublicKey)
	if !ok {
		return fmt.Errorf("%w: PKIX key is %T, not RSA", ErrInvalidKey, k)
	}
	h := sha256.Sum256(message)
	if rsa.VerifyPKCS1v15(rk, crypto.SHA256, h[:], sig) != nil {
		return ErrInvalidSignature
	}
	return nil
}
