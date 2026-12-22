#!/usr/bin/env python3
"""Generates testdata/openssl_vectors.json with OpenSSL 3.5 or later.

The vectors come from an independent implementation, so the Go tests check
interoperability, not only that this module agrees with itself:

  - ml-dsa-65 and ed25519: OpenSSL's seed, public key, and a signature over a
    fixed message;
  - rsa-pkcs1v15-sha256: a PKCS #8 key, its PKIX public key, and a signature;
  - cryptojs: `openssl enc -aes-256-cbc -md md5` output, the format of
    CryptoJS AES.encrypt with a passphrase.

Run from the repository root: python3 testdata/gen_openssl_vectors.py
"""
import base64
import json
import os
import re
import subprocess
import tempfile

MESSAGE = b"uug-ai/crypto openssl test vector"


def run(*args, data=None):
    return subprocess.run(args, input=data, check=True, capture_output=True).stdout


def b64(b):
    return base64.b64encode(b).decode()


def text_field(pem_path, name):
    """Reads a hex field such as `seed:` from `openssl pkey -text`."""
    text = run("openssl", "pkey", "-in", pem_path, "-text", "-noout").decode()
    m = re.search(rf"^{name}:\n((?:\s+[0-9a-f:]+\n)+)", text, re.M)
    return bytes.fromhex(re.sub(r"[\s:]", "", m.group(1)))


def signature_vector(tmp, algorithm, raw_public_len):
    key = os.path.join(tmp, f"{algorithm}.pem")
    msg = os.path.join(tmp, "msg")
    run("openssl", "genpkey", "-algorithm", algorithm, "-out", key)
    with open(msg, "wb") as f:
        f.write(MESSAGE)
    sig = run("openssl", "pkeyutl", "-sign", "-rawin", "-inkey", key, "-in", msg)
    spki = run("openssl", "pkey", "-in", key, "-pubout", "-outform", "DER")
    seed = text_field(key, "seed" if algorithm.startswith("ML-DSA") else "priv")
    return {
        "seed": b64(seed),
        "public": b64(spki[-raw_public_len:]),
        "message": b64(MESSAGE),
        "signature": b64(sig),
    }


def rsa_vector(tmp):
    key = os.path.join(tmp, "rsa.pem")
    run("openssl", "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048", "-out", key)
    pkcs8 = run("openssl", "pkcs8", "-topk8", "-nocrypt", "-in", key, "-outform", "DER")
    pkix = run("openssl", "pkey", "-in", key, "-pubout", "-outform", "DER")
    sig = run("openssl", "dgst", "-sha256", "-sign", key, data=MESSAGE)
    return {"private": b64(pkcs8), "public": b64(pkix), "message": b64(MESSAGE), "signature": b64(sig)}


def cryptojs_vector():
    passphrase = "correct horse battery staple"
    plaintext = b'{"action":"ptz","pan":-0.25}'
    salt = "0102030405060708"
    out = run("openssl", "enc", "-aes-256-cbc", "-md", "md5", "-S", salt,
              "-pass", f"pass:{passphrase}", data=plaintext)
    # With an explicit salt (-S), OpenSSL 3 leaves out the "Salted__" header
    # and the salt. CryptoJS always writes them, so add them here.
    if not out.startswith(b"Salted__"):
        out = b"Salted__" + bytes.fromhex(salt) + out
    return {"passphrase": passphrase, "plaintext": b64(plaintext), "ciphertext": b64(out)}


def main():
    version = run("openssl", "version").decode().strip()
    with tempfile.TemporaryDirectory() as tmp:
        vectors = {
            "generator": version,
            "ml-dsa-65": signature_vector(tmp, "ML-DSA-65", 1952),
            "ed25519": signature_vector(tmp, "ED25519", 32),
            "rsa-pkcs1v15-sha256": rsa_vector(tmp),
            "cryptojs": cryptojs_vector(),
        }
    path = os.path.join(os.path.dirname(__file__), "openssl_vectors.json")
    with open(path, "w") as f:
        json.dump(vectors, f, indent=2)
        f.write("\n")
    print(f"wrote {path} with {version}")


if __name__ == "__main__":
    main()
