#!/usr/bin/env python3
"""The PQ recipient's cross-tool interop: a vault sealed by the APP's
exact BC construction to [a gpg-generated RSA recipient + the PQ ML-KEM
recipient] must remain DECRYPTABLE BY GPG — gpg (2.4: no PQ support at
all; 2.5+: native) skips the algorithm-35 PKESK it cannot open and uses
its own. This is the "decodable with linux tools" property — the
project's backbone — surviving the PQ layer's arrival.

Also pinned: the decrypted payload = the envelope JSON the Linux TUI
(passlib) parses, so the TUI's round-trip is unaffected by the PQ
recipient's presence in keys/encrypt/.

Run:  python3 scripts/test_pq_envelope_interop.py
      (requires: gpg, java + the BC jars in ~/.m2 — scripts/build-bc.sh)
"""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

_HERE = os.path.dirname(os.path.abspath(__file__))
BC_CP = ";".join([  # Windows-safe separator is irrelevant here; ":" on posix
    os.path.expanduser(
        "~/.m2/repository/org/bouncycastle/bcprov-jdk18on/1.88-SNAPSHOT/"
        "bcprov-jdk18on-1.88-SNAPSHOT.jar"),
    os.path.expanduser(
        "~/.m2/repository/org/bouncycastle/bcpg-jdk18on/1.88-SNAPSHOT/"
        "bcpg-jdk18on-1.88-SNAPSHOT.jar"),
    os.path.expanduser(
        "~/.m2/repository/org/bouncycastle/bcutil-jdk18on/1.88-SNAPSHOT/"
        "bcutil-jdk18on-1.88-SNAPSHOT.jar"),
])
BC_CP = BC_CP.replace(";", ":")

# The envelope JSON: the SHAPE the Linux TUI parses (passlib's load).
ENVELOPE = json.dumps({
    "rev": 7,
    "deviceId": "interop-test",
    "items": [{
        "itemId": "interop-item-1", "shareId": "local",
        "data": {"type": "login",
                 "metadata": {"name": "Interop", "itemUuid": "interop-item-1"},
                 "content": {"itemEmail": "", "itemUsername": "interop",
                             "password": "s3cret-interop", "urls": [],
                             "totpUri": "", "passkeys": []}}},
    ],
}, separators=(",", ":"))

# The BC seal + the gpg's public key read, as ONE JVM run (the helper):
#   a[0] = the gpg public key's ARMOR in;  a[1] = vault.gpg out;
#   a[2] = the PQ public key's armor out (the record the repo would carry).
_JAVA_HELPER = """
import java.io.ByteArrayInputStream; import java.io.ByteArrayOutputStream;
import java.nio.file.*; import java.security.SecureRandom; import java.security.Security; import java.util.Date;
import java.util.Iterator;
import org.bouncycastle.bcpg.ArmoredInputStream;
import org.bouncycastle.bcpg.PublicKeyAlgorithmTags;
import org.bouncycastle.openpgp.*;
import org.bouncycastle.openpgp.operator.bc.*;
import org.bouncycastle.openpgp.operator.jcajce.JcaKeyFingerprintCalculator;

public class Seal {
  public static void main(String[] a) throws Exception {
    Security.insertProviderAt(new org.bouncycastle.jce.provider.BouncyCastleProvider(), 1);
    // THE GPG RECIPIENT: the armored export in, the ring parsed — the
    // encryption-capable keys only (the app's loadRecipientKeys rule).
    PGPPublicKeyRingCollection rings = new PGPPublicKeyRingCollection(
        PGPUtil.getDecoderStream(new ByteArrayInputStream(
            Files.readAllBytes(Path.of(a[0])))),
        new JcaKeyFingerprintCalculator());
    java.util.List<PGPPublicKey> recipients = new java.util.ArrayList<>();
    Iterator<PGPPublicKeyRing> it = rings.getKeyRings();
    while (it.hasNext()) {
      PGPPublicKeyRing ring = it.next();
      java.util.Iterator<PGPPublicKey> kit = ring.getPublicKeys();
      while (kit.hasNext()) {
        PGPPublicKey k = kit.next();
        if (k.isEncryptionKey()) recipients.add(k);
      }
    }
    if (recipients.isEmpty()) throw new IllegalStateException("no encryption keys in the gpg export");
    // THE PQ RECIPIENT: the app's PqRecipient flow (v4, algorithm 35).
    PGPKeyPair pq = new BcPGPKeyPairGeneratorProvider()
        .get(org.bouncycastle.bcpg.PublicKeyPacket.VERSION_4,
             new Date((System.currentTimeMillis() / 1000) * 1000))
        .generateMLKEM768X25519KeyPair();
    recipients.add(pq.getPublicKey());
    // THE APP'S EXACT ENVELOPE CONSTRUCTION (encryptToBytes): the
    // AES-256 SEIPD v1 + the partial-length literal streaming.
    PGPEncryptedDataGenerator encGen = new PGPEncryptedDataGenerator(
        new BcPGPDataEncryptorBuilder(
            org.bouncycastle.bcpg.SymmetricKeyAlgorithmTags.AES_256)
            .setWithIntegrityPacket(true)
            .setSecureRandom(new SecureRandom()));
    for (PGPPublicKey k : recipients) encGen.addMethod(
        new BcPublicKeyKeyEncryptionMethodGenerator(k));
    ByteArrayOutputStream out = new ByteArrayOutputStream();
    byte[] buf = new byte[1 << 16];
    // THE TWO-BUFFER RULE (measured the hard way): BC 1.88's partial-mode
    // BCPGOutputStream RETAINS the caller's array by reference, and the
    // literal generator retains its own — one shared array here corrupts
    // the SEIPD's buffered header (gpg/BC both read "version 0"). The
    // app's encryptToBytes already passes a FRESH array to open(); the
    // helper must too.
    try (java.io.OutputStream encOut = encGen.open(out, new byte[1 << 16])) {
      try (java.io.OutputStream litOut = new PGPLiteralDataGenerator().open(
               encOut, PGPLiteralData.BINARY, "state/10.gpg", new Date(), buf)) {
        litOut.write(Files.readAllBytes(Path.of(a[3])));
      }
    }
    Files.write(Path.of(a[1]), out.toByteArray());
    // The PQ recipient's public record (the repo's keys/encrypt form).
    ByteArrayOutputStream armor = new ByteArrayOutputStream();
    org.bouncycastle.bcpg.ArmoredOutputStream aos = new org.bouncycastle.bcpg.ArmoredOutputStream(armor);
    aos.write(pq.getPublicKey().getEncoded());
    aos.close();
    Files.writeString(Path.of(a[2]), armor.toString("ISO-8859-1"));
  }
}
"""


class TestPqEnvelopeInterop(unittest.TestCase):

    def test_gpg_skips_the_pq_pkesk_and_opens_its_own(self):
        with tempfile.TemporaryDirectory() as workdir:
            gnupghome = os.path.join(workdir, "gnupg")
            os.makedirs(gnupghome, mode=0o700)
            env = dict(os.environ, GNUPGHOME=gnupghome)
            # THE GPG RECIPIENT: a fast RSA-2048 encryption key (no
            # passphrase — the loopback pinentry).
            subprocess.check_call(
                ["gpg", "--batch", "--pinentry-mode", "loopback",
                 "--passphrase", "", "--quick-generate-key",
                 "interop <interop@test.local>", "rsa2048", "encr", "0"],
                env=env, stdout=subprocess.DEVNULL)
            pub = subprocess.check_output(
                ["gpg", "--armor", "--export", "interop@test.local"], env=env)
            open(os.path.join(workdir, "gpg-pub.asc"), "wb").write(pub)

            payload_path = os.path.join(workdir, "envelope.json")
            with open(payload_path, "w") as f:
                f.write(ENVELOPE)
            helper = os.path.join(workdir, "Seal.java")
            with open(helper, "w") as f:
                f.write(_JAVA_HELPER)
            subprocess.check_call(
                ["java", "-cp", BC_CP, helper,
                 os.path.join(workdir, "gpg-pub.asc"),
                 os.path.join(workdir, "vault.gpg"),
                 os.path.join(workdir, "pq-pub.asc"),
                 payload_path],
                stdout=subprocess.DEVNULL)
            vault = open(os.path.join(workdir, "vault.gpg"), "rb").read()
            self.assertGreater(len(vault), 0)

            # THE WIRE PROOF: the envelope carries BOTH PKESKs — the gpg
            # one and the PQ (algorithm 35) one. gpg 2.4 exits non-zero
            # complaining about the unsupported algorithm — its STDOUT
            # still carries the packet listing; assert on that.
            packets = subprocess.run(
                ["gpg", "--list-packets", os.path.join(workdir, "vault.gpg")],
                env=env, capture_output=True, text=True).stdout
            self.assertIn("algo 35", packets,
                          "the PQ PKESK must ride the envelope")
            self.assertIn("algo 1", packets,
                          "the gpg recipient's PKESK must ride the envelope")

            # THE BACKBONE: gpg decrypts — its own recipient's PKESK
            # opens the envelope, the PQ one is skipped, unknown-algo
            # tolerance intact.
            r = subprocess.run(
                ["gpg", "--batch", "--pinentry-mode", "loopback",
                 "--passphrase", "", "--decrypt",
                 os.path.join(workdir, "vault.gpg")],
                env=env, capture_output=True)
            self.assertEqual(r.returncode, 0,
                             f"gpg decrypt failed: {r.stderr.decode()[-400:]}")
            self.assertEqual(r.stdout.decode(), ENVELOPE)


if __name__ == "__main__":
    unittest.main()
