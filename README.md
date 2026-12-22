# crypto

[![Go Version](https://img.shields.io/badge/Go-1.26-blue.svg)](https://go.dev/)
[![License](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![Go Reference](https://pkg.go.dev/badge/github.com/uug-ai/crypto.svg)](https://pkg.go.dev/github.com/uug-ai/crypto)

Algorithm-agile encryption and signatures for Kerberos Hub and Kerberos Agent, with hybrid post-quantum algorithms.

Every key, ciphertext and signature names its algorithm. Readers follow those names, checked against a policy of accepted algorithms. Configuration only decides what **new** data is written with, so you can switch algorithms (for example from RSA to ML-DSA, or from X-Wing to a successor) without losing access to anything already encrypted or signed.

## Installation

```bash
go get github.com/uug-ai/crypto
```

Requires Go 1.26 or later, for `crypto/hpke`.

## Packages

| Package | What it does |
|---|---|
| [`pkg/envelope`](pkg/envelope) | The versioned message format: encrypts to a recipient and signs as the sender, bound to a context string. Start here. |
| [`pkg/seal`](pkg/seal) | Public-key encryption with HPKE ([RFC 9180](https://www.rfc-editor.org/rfc/rfc9180)), using Go's `crypto/hpke`. |
| [`pkg/sign`](pkg/sign) | Signatures with algorithm-tagged keys, a policy of accepted algorithms and a set of trusted keys. |
| [`pkg/legacy`](pkg/legacy) | The MQTT formats Hub and Agent use today (CryptoJS AES and an RSA key wrap), for agents that haven't been upgraded. Not for new data. |

## Algorithms

| Purpose | Identifier | Algorithm | Post-quantum | Implementation |
|---|---|---|---|---|
| Encryption (recommended) | HPKE KEM `0x647a`, KDF `0x0001`, AEAD `0x0002` (`seal.XWing`) | X-Wing (X25519 + ML-KEM-768), HKDF-SHA256, AES-256-GCM | Yes, hybrid | Go standard library |
| Encryption | HPKE KEM `0x0041` | ML-KEM-768 ([FIPS 203](https://csrc.nist.gov/pubs/fips/203/final)) | Yes | Go standard library |
| Signatures (recommended) | `ml-dsa-65+ed25519` | ML-DSA-65 and Ed25519; both must verify | Yes, hybrid | [circl](https://github.com/cloudflare/circl) + Go standard library |
| Signatures | `ml-dsa-65` | ML-DSA-65 ([FIPS 204](https://csrc.nist.gov/pubs/fips/204/final)) | Yes | circl |
| Signatures | `ed25519` | Ed25519 | No | Go standard library |
| Signatures (existing keys only) | `rsa-pkcs1v15-sha256` | RSASSA-PKCS1-v1_5 with SHA-256 | No | Go standard library |

HPKE suites use the numbers from the [IANA HPKE registry](https://www.iana.org/assignments/hpke/hpke.xhtml), so other HPKE implementations can read them. The hybrid choices follow BSI and ANSSI guidance for the transition period: a hybrid stays secure as long as either of its parts does.

ML-DSA comes from circl until Go's standard library ships it. Behind the `sign.Algorithm` name, that swap won't change keys or signatures.

`ml-dsa-65+ed25519` is this module's own format, not the IETF composite signature format ([draft-ietf-lamps-pq-composite-sigs](https://datatracker.ietf.org/doc/draft-ietf-lamps-pq-composite-sigs/)), so other libraries can't verify it as is. The key is the ML-DSA-65 seed followed by the Ed25519 seed (public key: the two public keys, in that order), and the signature is the ML-DSA-65 signature followed by the Ed25519 one. The ML-DSA-65 part signs the message with the FIPS 204 context `uug-ai/crypto ml-dsa-65+ed25519`; the Ed25519 part signs that same string, a zero byte, then the message. Another implementation, such as a TypeScript port, must build it exactly this way.

## Usage

Hub seals a command to an agent and signs it:

```go
import (
    "github.com/uug-ai/crypto/pkg/envelope"
    "github.com/uug-ai/crypto/pkg/seal"
    "github.com/uug-ai/crypto/pkg/sign"
)

suites := seal.Policy{Write: seal.XWing, Accept: []seal.Suite{seal.XWing}}

// agentKey is the agent's *seal.PublicKey; hubKey is Hub's *sign.PrivateKey.
e, err := envelope.Seal(envelope.SealOptions{
    Context: "kerberos/mqtt/command/v1",
    To:      agentKey,
    Suites:  suites,
    Signer:  hubKey,
}, []byte(`{"action":"ptz","pan":-0.25,"ts":1797840000}`))

wire, err := json.Marshal(e)
```

The agent opens it, and only accepts it if Hub signed it:

```go
trusted, err := sign.NewKeySet(hubPublicKey)

var e envelope.Envelope
err = json.Unmarshal(wire, &e)

plaintext, err := envelope.Open(&e, envelope.OpenOptions{
    Context:          "kerberos/mqtt/command/v1",
    Key:              agentPrivateKey,
    Suites:           suites,
    Signatures:       sign.Policy{Accept: []sign.Algorithm{sign.MLDSA65Ed25519}},
    Signers:          trusted,
    RequireSignature: true,
})
```

The envelope on the wire:

```json
{"v":1,"kem":25722,"kdf":1,"aead":2,"kid":"agent-1/2027-01","ct":"…","sig":{"alg":"ml-dsa-65+ed25519","kid":"hub/2027-01","val":"…"}}
```

## Switching algorithms

| To… | Change |
|---|---|
| Write new envelopes with another suite | Add it to `seal.Policy.Accept` on every reader first, then set `seal.Policy.Write` on the writers. |
| Stop accepting an old suite | Remove it from `seal.Policy.Accept` once nothing writes it any more. |
| Sign with a new algorithm or rotate a key | Add the new public key to the readers' `sign.KeySet` (and its algorithm to `sign.Policy.Accept`), then sign with the new private key. Key IDs keep old and new keys apart. |

Readers always change before writers. Once a peer is known to support the new algorithms, stop accepting the old ones from that peer; otherwise an attacker can force a downgrade.

## Security notes

- **Sign what you send.** HPKE encrypts to a public key, so anyone who has the recipient's public key can seal a message to it. Only a signature from a trusted key tells the recipient who sent it. Setting `Signers` makes a signature required; also set `RequireSignature` wherever a sender must be known, so a missing key set fails closed.
- **Unchecked signatures mean nothing.** If you open without `Signers` or `RequireSignature`, the envelope's `sig` isn't verified and anyone could have written it: don't use it to identify or log the sender.
- **The signer is bound to the ciphertext.** The signer's algorithm and key ID are part of the HPKE info, so another trusted signer can't strip a signature and sign the same ciphertext as its own: the result no longer decrypts.
- **Replay.** An envelope is bound to its context, recipient and suite, so it can't be moved into another protocol. Sending the same envelope again in the same context isn't detected here: put a timestamp or nonce in the plaintext and check it.
- **Order of checks.** `envelope.Open` checks the version, the suite policy, the recipient key and the signature before it decrypts anything.
- **Legacy formats.** `pkg/legacy` has no integrity protection and isn't post-quantum. Use it only to talk to agents that don't support envelopes yet. Its padding and key-wrap checks run in constant time, but never let a sender see that a legacy message failed to decrypt. `CheckWrappedKeyRSA` only compares a wrapped key with the one you expect; it never returns the unwrapped key.

## Tests and test vectors

```bash
go test ./...
```

- `testdata/openssl_vectors.json` comes from OpenSSL 3.5 (`testdata/gen_openssl_vectors.py`), an independent implementation: ML-DSA-65 and Ed25519 keys and signatures, an RSA signature, and a CryptoJS-format ciphertext.
- `testdata/envelope_v1.json` is a stored version 1 envelope with its (test-only) keys. If it stops opening, the wire format changed: that needs a new `envelope.Version`, not a regenerated vector. Other implementations, such as the Hub frontend's, can use it to check they read the format correctly.

## License

MIT, see [LICENSE](LICENSE).
