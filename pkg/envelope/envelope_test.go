package envelope

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"os"
	"testing"

	"github.com/uug-ai/crypto/pkg/seal"
	"github.com/uug-ai/crypto/pkg/sign"
)

var update = flag.Bool("update", false, "rewrite testdata/envelope_v1.json")

const context = "kerberos/mqtt/command/v1"

var plaintext = []byte(`{"action":"ptz","pan":-0.25,"ts":1797840000}`)

type fixture struct {
	agent    *seal.PrivateKey
	agentPub *seal.PublicKey
	hub      *sign.PrivateKey
	hubPub   *sign.PublicKey
	suites   seal.Policy
	sigs     sign.Policy
	trusted  *sign.KeySet
}

func newFixture(t *testing.T) fixture {
	t.Helper()
	agent, err := seal.GenerateKey(seal.KEMXWing, "agent-1/2027-01")
	if err != nil {
		t.Fatal(err)
	}
	agentPub, _ := agent.Public()
	hub, err := sign.GenerateKey(sign.MLDSA65Ed25519, "hub/2027-01")
	if err != nil {
		t.Fatal(err)
	}
	hubPub, _ := hub.Public()
	trusted, err := sign.NewKeySet(hubPub)
	if err != nil {
		t.Fatal(err)
	}
	return fixture{
		agent: agent, agentPub: agentPub, hub: hub, hubPub: hubPub,
		suites:  seal.Policy{Write: seal.XWing, Accept: []seal.Suite{seal.XWing}},
		sigs:    sign.Policy{Accept: []sign.Algorithm{sign.MLDSA65Ed25519}},
		trusted: trusted,
	}
}

func (f fixture) seal(t *testing.T) *Envelope {
	t.Helper()
	e, err := Seal(SealOptions{Context: context, To: f.agentPub, Suites: f.suites, Signer: f.hub}, plaintext)
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func (f fixture) openOptions() OpenOptions {
	return OpenOptions{Context: context, Key: f.agent, Suites: f.suites, Signatures: f.sigs, Signers: f.trusted, RequireSignature: true}
}

func TestRoundTrip(t *testing.T) {
	f := newFixture(t)
	e := f.seal(t)
	if e.Version != Version || e.Suite() != seal.XWing || e.KeyID != "agent-1/2027-01" || e.Signature == nil {
		t.Fatalf("unexpected header: %+v", e)
	}
	// Through the wire format.
	b, err := json.Marshal(e)
	if err != nil {
		t.Fatal(err)
	}
	var back Envelope
	if err := json.Unmarshal(b, &back); err != nil {
		t.Fatal(err)
	}
	pt, err := Open(&back, f.openOptions())
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(pt, plaintext) {
		t.Fatalf("got %q", pt)
	}
}

func TestOpenRejects(t *testing.T) {
	f := newFixture(t)
	other, _ := sign.GenerateKey(sign.MLDSA65Ed25519, "attacker")
	ed, _ := sign.GenerateKey(sign.Ed25519, "hub/old")
	edPub, _ := ed.Public()
	withEd, _ := sign.NewKeySet(f.hubPub, edPub)
	mlkemOnly := seal.Suite{KEM: seal.KEMMLKEM768, KDF: seal.KDFHKDFSHA256, AEAD: seal.AEADAES256GCM}
	mlkemKey, _ := seal.GenerateKey(seal.KEMMLKEM768, "agent-1/2027-01")
	mlkemPub, _ := mlkemKey.Public()

	tests := []struct {
		name   string
		mutate func(e *Envelope, o *OpenOptions)
		want   error
	}{
		{"other context", func(e *Envelope, o *OpenOptions) { o.Context = "kerberos/mqtt/reply/v1" }, sign.ErrInvalidSignature},
		{"empty context", func(e *Envelope, o *OpenOptions) { o.Context = "" }, ErrContext},
		{"future version", func(e *Envelope, o *OpenOptions) { e.Version = 2 }, ErrVersion},
		{"other recipient", func(e *Envelope, o *OpenOptions) { e.KeyID = "agent-2/2027-01" }, ErrWrongKey},
		{"no key", func(e *Envelope, o *OpenOptions) { o.Key = nil }, ErrWrongKey},
		{"tampered ciphertext", func(e *Envelope, o *OpenOptions) { e.Ciphertext[len(e.Ciphertext)-1] ^= 1 }, sign.ErrInvalidSignature},
		{"signature stripped", func(e *Envelope, o *OpenOptions) { e.Signature = nil }, ErrSignatureRequired},
		{"untrusted signer", func(e *Envelope, o *OpenOptions) {
			msg, _ := signedBytes(mustHeader(t, e), e, other.Alg, other.ID)
			sig, _ := other.Sign(msg)
			e.Signature = &sig
		}, sign.ErrUnknownKey},
		{"signature algorithm not accepted", func(e *Envelope, o *OpenOptions) {
			msg, _ := signedBytes(mustHeader(t, e), e, ed.Alg, ed.ID)
			sig, _ := ed.Sign(msg)
			e.Signature = &sig
			o.Signers = withEd
		}, sign.ErrNotAccepted},
		{"suite not accepted (downgrade)", func(e *Envelope, o *OpenOptions) {
			d, err := Seal(SealOptions{Context: context, To: mlkemPub, Suites: seal.Policy{Write: mlkemOnly}, Signer: f.hub}, plaintext)
			if err != nil {
				t.Fatal(err)
			}
			*e = *d
		}, seal.ErrNotAccepted},
		{"suite relabelled", func(e *Envelope, o *OpenOptions) {
			e.AEAD = 0x0003
			o.Suites.Accept = append(o.Suites.Accept, e.Suite())
		}, sign.ErrInvalidSignature},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := f.seal(t)
			o := f.openOptions()
			tt.mutate(e, &o)
			if _, err := Open(e, o); !errors.Is(err, tt.want) {
				t.Fatalf("Open = %v, want %v", err, tt.want)
			}
		})
	}
}

func mustHeader(t *testing.T, e *Envelope) []byte {
	t.Helper()
	h, err := header(context, e)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

// Without signature checks, the context and header still bind the ciphertext.
func TestUnsigned(t *testing.T) {
	f := newFixture(t)
	e, err := Seal(SealOptions{Context: context, To: f.agentPub, Suites: f.suites}, plaintext)
	if err != nil {
		t.Fatal(err)
	}
	if e.Signature != nil {
		t.Fatal("unsigned envelope has a signature")
	}
	o := OpenOptions{Context: context, Key: f.agent, Suites: f.suites}
	if pt, err := Open(e, o); err != nil || !bytes.Equal(pt, plaintext) {
		t.Fatalf("Open = %q, %v", pt, err)
	}
	o.Context = "kerberos/mqtt/reply/v1"
	if _, err := Open(e, o); !errors.Is(err, seal.ErrDecrypt) {
		t.Fatalf("other context = %v, want seal.ErrDecrypt", err)
	}
	e.KeyID = "relabelled"
	o.Context = context
	o.Key = &seal.PrivateKey{KEM: f.agent.KEM, ID: "relabelled", Key: f.agent.Key}
	if _, err := Open(e, o); !errors.Is(err, seal.ErrDecrypt) {
		t.Fatalf("relabelled key ID = %v, want seal.ErrDecrypt", err)
	}
}

// vector is a stored envelope with the keys to open it. If this test fails
// after a change, the wire format changed: that needs a new Version, not an
// updated vector.
type vector struct {
	Context   string          `json:"context"`
	Plaintext string          `json:"plaintext"`
	Recipient seal.PrivateKey `json:"recipient"`
	Sender    sign.PublicKey  `json:"sender"`
	Envelope  json.RawMessage `json:"envelope"`
}

func TestStoredVector(t *testing.T) {
	const path = "../../testdata/envelope_v1.json"
	if *update {
		f := newFixture(t)
		e := f.seal(t)
		eb, _ := json.Marshal(e)
		b, _ := json.MarshalIndent(vector{Context: context, Plaintext: string(plaintext), Recipient: *f.agent, Sender: *f.hubPub, Envelope: eb}, "", "  ")
		if err := os.WriteFile(path, append(b, '\n'), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var v vector
	if err := json.Unmarshal(b, &v); err != nil {
		t.Fatal(err)
	}
	var e Envelope
	if err := json.Unmarshal(v.Envelope, &e); err != nil {
		t.Fatal(err)
	}
	trusted, _ := sign.NewKeySet(&v.Sender)
	pt, err := Open(&e, OpenOptions{
		Context:          v.Context,
		Key:              &v.Recipient,
		Suites:           seal.Policy{Accept: []seal.Suite{seal.XWing}},
		Signatures:       sign.Policy{Accept: []sign.Algorithm{v.Sender.Alg}},
		Signers:          trusted,
		RequireSignature: true,
	})
	if err != nil {
		t.Fatalf("stored v1 envelope no longer opens: %v", err)
	}
	if string(pt) != v.Plaintext {
		t.Fatalf("got %q", pt)
	}
}
