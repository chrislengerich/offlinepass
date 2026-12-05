#!/usr/bin/env python3
"""Verifies the screenlock commit signature embedded in a vault commit.

Screenlock-enrolled commits carry an ECDSA signature over the exact commit
payload in a custom armor block (git's verify-commit can't parse non-PGP
blocks). This script reconstructs the signed payload the same way git
does for GPG signatures (strip the gpgsig block + one trailing newline)
and verifies the embedded signature against the published public key
(keys/keystore-signer.pub).

Usage:
  python3 scripts/verify-commit-sig.py <repo-dir> [<ref>]   # ref default HEAD
"""
import base64
import re
import subprocess
import sys

ARMOR_BEGIN = b"-----BEGIN OFFLINEPASS SIGNATURE-----"
ARMOR_END = b"-----END OFFLINEPASS SIGNATURE-----"


def commit_object(repo: str, ref: str) -> bytes:
    return subprocess.check_output(["git", "-C", repo, "cat-file", "commit", ref])


def signed_payload(commit: bytes) -> bytes:
    """The exact bytes that were signed: the commit object with the gpgsig
    header block removed and one trailing newline dropped."""
    lines = commit.split(b"\n")
    out, skipping = [], False
    for line in lines:
        if line.startswith(b"gpgsig "):
            skipping = True
            continue
        if skipping and line.startswith(b" "):
            continue
        skipping = False
        out.append(line)
    payload = b"\n".join(out)
    if payload.endswith(b"\n"):
        payload = payload[:-1]
    return payload


def extract_signature(commit: bytes) -> bytes:
    i = commit.find(ARMOR_BEGIN)
    j = commit.find(ARMOR_END, i)
    if i < 0 or j < 0:
        raise SystemExit("no OFFLINEPASS signature block in this commit")
    block = commit[i:j]
    b64 = b"".join(
        line for line in block.split(b"\n")
        if line and not line.startswith(b"-----")
    )
    return base64.b64decode(b64)


def main() -> None:
    repo = sys.argv[1] if len(sys.argv) > 1 else "."
    ref = sys.argv[2] if len(sys.argv) > 2 else "HEAD"
    # Optional: the public key file (default = the screenlock signer's).
    pub_path = sys.argv[3] if len(sys.argv) > 3 else f"{repo}/keys/keystore-signer.pub"
    commit = commit_object(repo, ref)
    payload = signed_payload(commit)
    signature = extract_signature(commit)

    pem = open(pub_path, "rb").read()
    open("/tmp/verify-pub.pem", "wb").write(pem)
    open("/tmp/verify-sig.der", "wb").write(signature)
    open("/tmp/verify-payload.bin", "wb").write(payload)
    alg = spki_algorithm(pem)
    if alg == "ML-DSA-87":
        # THE PQ CARD SIGNER (a YubiKey whose SIG slot carries ML-DSA-87):
        # pure FIPS 204 — openssl ≥ 3.2 verifies with -rawin, no digest.
        ok = subprocess.call(
            ["openssl", "pkeyutl", "-verify", "-pubin",
             "-inkey", "/tmp/verify-pub.pem", "-rawin",
             "-in", "/tmp/verify-payload.bin",
             "-sigfile", "/tmp/verify-sig.der"],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL) == 0
    elif alg == "RSA":
        # THE V2 SCREENLOCK SIGNER: RSA-2048-PSS over SHA-384. The salt
        # length recovers from the signature (`auto`) — BC's JCA PSS and
        # openssl agree either way.
        ok = subprocess.call(
            ["openssl", "pkeyutl", "-verify", "-pubin",
             "-inkey", "/tmp/verify-pub.pem",
             "-in", "/tmp/verify-payload.bin",
             "-sigfile", "/tmp/verify-sig.der",
             "-digest", "sha384",
             "-pkeyopt", "rsa_padding_mode:pss",
             "-pkeyopt", "rsa_pss_saltlen:auto"],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL) == 0
    elif alg == "EC":
        # THE LEGACY SCREENLOCK SIGNER: EC P-256, SHA256withECDSA.
        ok = subprocess.call(
            ["openssl", "dgst", "-sha256", "-verify", "/tmp/verify-pub.pem",
             "-signature", "/tmp/verify-sig.der", "/tmp/verify-payload.bin"],
            stdout=subprocess.DEVNULL) == 0
    else:
        print(f"screenlock commit signature: UNKNOWN KEY ALGORITHM ({alg})")
        sys.exit(1)
    print("screenlock commit signature: " + ("VALID" if ok else "INVALID"))
    sys.exit(0 if ok else 1)


# The SPKI AlgorithmIdentifier OIDs (DER encodings — substring probes on
# the decoded PEM body; the ML-DSA OIDs are FIPS 204's, .19 = ML-DSA-87).
_OIDs = [
    ("ML-DSA-87", bytes.fromhex("0609608648016503040313")),
    ("ML-DSA-65", bytes.fromhex("0609608648016503040312")),
    ("RSA", bytes.fromhex("06092a864886f70d010101")),
    ("EC", bytes.fromhex("06072a8648ce3d0201")),
]


def spki_algorithm(pem: bytes) -> str:
    body = b"".join(
        line.strip() for line in pem.split(b"\n")
        if line and not line.startswith(b"-----"))
    der = base64.b64decode(body)
    for name, oid in _OIDs:
        if oid in der:
            return name
    return "unknown"


if __name__ == "__main__":
    main()
