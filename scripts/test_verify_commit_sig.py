#!/usr/bin/env python3
"""The verify-commit-sig.py contract test: every generation's branch —
the legacy EC P-256 (the existing deployments' verification must stay
unbroken by the dispatch), the v2 RSA-2048-PSS (the StrongBox signer),
and the ML-DSA-87 (the PQ card signer's verify path, openssl ≥ 3.2).

Each case forges a commit carrying the OFFLINEPASS SIGNATURE armor —
the signed payload reconstructed exactly the way the script does (the
gpgsig block stripped + one trailing newline dropped) — signs it with
BC (the jars the Android app consumes, so the wire format here is the
wire format the device produces), and runs the script against a
temporary repo. No hardware needed.

Run:  python3 scripts/test_verify_commit_sig.py
      (requires: git, openssl ≥ 3.2 for the ML-DSA case, java + the BC
      jars in ~/.m2 — scripts/build-bc.sh builds them)
"""
import base64
import importlib.util
import os
import subprocess
import sys
import tempfile
import unittest

_HERE = os.path.dirname(os.path.abspath(__file__))
_spec = importlib.util.spec_from_file_location(
    "verify_commit_sig", os.path.join(_HERE, "verify-commit-sig.py"))
verify_commit_sig = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(verify_commit_sig)

BC_JAR = os.path.expanduser(
    "~/.m2/repository/org/bouncycastle/bcprov-jdk18on/1.88-SNAPSHOT/"
    "bcprov-jdk18on-1.88-SNAPSHOT.jar")

# scheme → (the JCA Signature transformation, the KPG spec's Java snippet)
_SCHEMES = {
    "EC":    ("SHA256withECDSA", None),
    "RSA":   ("SHA384withRSA/PSS", None),
    "MLDSA": ("ML-DSA-87", "org.bouncycastle.jcajce.spec.MLDSAParameterSpec.ml_dsa_87"),
}


def _bc_sign(scheme: str, payload: bytes, workdir: str) -> bytes:
    """Signs [payload] with a FRESH BC key of [scheme]; returns the raw
    signature. The keygen spec mirrors the app's (the RSA: PSS + SHA-384
    declared at generation — the keystore's INCOMPATIBLE_PADDING_MODE
    lesson). One JVM run per call."""
    jca_sig, mldsa_spec = _SCHEMES[scheme]
    payload_path = os.path.join(workdir, "payload.bin")
    with open(payload_path, "wb") as f:
        f.write(payload)
    # The keygen block is scheme-conditional (the emitted Java compiles
    # for ONE scheme — the branches don't coexist).
    if scheme == "MLDSA":
        keygen = (
            '      KeyPairGenerator kpg = KeyPairGenerator.getInstance("ML-DSA-87", "BC");\n'
            f'      kpg.initialize({mldsa_spec});\n')
        sign_alg = "ML-DSA-87"
    else:
        keygen = (
            f'      KeyPairGenerator kpg = KeyPairGenerator.getInstance("{scheme}", "BC");\n'
            '      if (kpg.getAlgorithm().equals("EC"))\n'
            '        kpg.initialize(new java.security.spec.ECGenParameterSpec("secp256r1"));\n'
            '      else\n'
            '        kpg.initialize(new java.security.spec.RSAKeyGenParameterSpec(2048,\n'
            '            java.security.spec.RSAKeyGenParameterSpec.F4));\n')
        sign_alg = jca_sig
    helper = os.path.join(workdir, "Sig.java")
    with open(helper, "w") as f:
        f.write(
            "import java.nio.file.*; import java.security.*; import java.util.Base64;\n"
            "public class Sig {\n"
            "  public static void main(String[] a) throws Exception {\n"
            "    Security.addProvider(new org.bouncycastle.jce.provider.BouncyCastleProvider());\n"
            "    byte[] payload = Files.readAllBytes(Path.of(a[0]));\n"
            + keygen +
            "    KeyPair kp = kpg.generateKeyPair();\n"
            "    PublicKey pub = kp.getPublic();\n"
            f'    Signature s = Signature.getInstance("{sign_alg}", "BC");\n'
            "    s.initSign(kp.getPrivate());\n"
            "    s.update(payload);\n"
            "    Files.write(Path.of(a[1]), s.sign());\n"
            "    Base64.Encoder enc = Base64.getMimeEncoder(64, new byte[]{(byte)'\\n'});\n"
            "    Files.writeString(Path.of(a[2]),\n"
            '      "-----BEGIN PUBLIC KEY-----\\n" + enc.encodeToString(pub.getEncoded())\n'
            '      + "\\n-----END PUBLIC KEY-----\\n");\n'
            "  }\n"
            "}\n")
    sig_path = os.path.join(workdir, "sig.der")
    subprocess.check_call(
        ["java", "-cp", BC_JAR, helper, os.path.join(workdir, "payload.bin"), sig_path,
         os.path.join(workdir, "pub.pem")],
        cwd=workdir, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    return open(sig_path, "rb").read()


class TestVerifyCommitSig(unittest.TestCase):

    def _make_repo(self, workdir: str) -> tuple:
        """A repo with ONE unsigned commit; returns (repo, the clean
        payload — the script's rule: the gpgsig-less body minus the final
        newline)."""
        repo = os.path.join(workdir, "repo")
        env = dict(os.environ,
                   GIT_AUTHOR_NAME="t", GIT_AUTHOR_EMAIL="t@t",
                   GIT_COMMITTER_NAME="t", GIT_COMMITTER_EMAIL="t@t")
        subprocess.check_call(["git", "init", "-q", "-b", "main", repo], env=env)
        with open(os.path.join(repo, "10.gpg"), "wb") as f:
            f.write(b"vault body\n")
        subprocess.check_call(["git", "-C", repo, "add", "10.gpg"], env=env)
        subprocess.check_call(["git", "-C", repo, "commit", "-q", "-m", "test",
                               "--no-gpg-sign"], env=env)
        body = subprocess.check_output(
            ["git", "-C", repo, "cat-file", "commit", "HEAD"])
        lines = body.split(b"\n")
        self.assertEqual(lines[-1], b"")
        return repo, b"\n".join(lines[:-1])

    def _forge(self, repo: str, payload: bytes, sig: bytes, pub_pem: bytes):
        """HEAD gains the OFFLINEPASS armor over [payload] (the script's
        own reconstruction must invert it exactly)."""
        body = subprocess.check_output(
            ["git", "-C", repo, "cat-file", "commit", "HEAD"])
        lines = body.split(b"\n")
        # THE PAYLOAD ROUND-TRIP: the script's rule reproduces [payload].
        clean = b"\n".join(lines[:-1])
        self.assertEqual(clean, payload)
        b64 = base64.encodebytes(sig).decode()
        armor = (f"-----BEGIN OFFLINEPASS SIGNATURE-----\n{b64}"
                 "-----END OFFLINEPASS SIGNATURE-----\n")
        sig_block = ("gpgsig " + armor.strip()).replace("\n", "\n ")
        text_lines = [l.decode() for l in lines[:-1]]
        head = text_lines[:-1]           # the headers
        msg = text_lines[-1]             # the message line
        new = "\n".join(head + [sig_block, msg]) + "\n"
        oid = subprocess.check_output(
            ["git", "-C", repo, "hash-object", "-t", "commit", "-w", "--stdin"],
            input=new.encode()).decode().strip()
        subprocess.check_call(["git", "-C", repo, "update-ref", "HEAD", oid])
        pub = os.path.join(repo, "keys", "keystore-signer.pub")
        os.makedirs(os.path.dirname(pub), exist_ok=True)
        with open(pub, "wb") as f:
            f.write(pub_pem)

    def _run_script(self, repo: str):
        return subprocess.run(
            [sys.executable, os.path.join(_HERE, "verify-commit-sig.py"),
             repo, "HEAD"],
            capture_output=True, text=True)

    def _round_trip(self, scheme: str, expected_alg: str):
        with tempfile.TemporaryDirectory() as workdir:
            repo, payload = self._make_repo(workdir)
            sig = _bc_sign(scheme, payload, workdir)
            pub_pem = open(os.path.join(workdir, "pub.pem"), "rb").read()
            self.assertEqual(verify_commit_sig.spki_algorithm(pub_pem), expected_alg)
            self._forge(repo, payload, sig, pub_pem)
            r = self._run_script(repo)
            self.assertEqual(r.returncode, 0, f"{scheme}: {r.stdout} {r.stderr}")
            self.assertIn("VALID", r.stdout)

    def test_legacy_ec_p256_branch(self):
        self._round_trip("EC", "EC")

    def test_rsa2048_pss_branch(self):
        self._round_trip("RSA", "RSA")

    def test_mldsa87_branch(self):
        self._round_trip("MLDSA", "ML-DSA-87")


if __name__ == "__main__":
    unittest.main()
