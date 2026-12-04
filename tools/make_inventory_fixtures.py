"""Generate the synthetic key and certificate corpus in fixtures/inventory.

Every key here is freshly generated, throwaway test material. Nothing is a real
credential. The expected classifications live in fixtures/inventory/expected.json,
which is written by hand and is not produced by this script.

Requirements beyond the package: the `bcrypt` module (only to write the
passphrase-protected OpenSSH key) and the JDK `keytool` (only for the legacy
JKS file). Run:  python tools/make_inventory_fixtures.py fixtures/inventory
"""
import datetime
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives import serialization as s
from cryptography.hazmat.primitives.asymmetric import dh, dsa, ec, ed448, ed25519, mldsa, mlkem, padding, rsa, x25519
from cryptography.hazmat.primitives.serialization import pkcs7, pkcs12
from cryptography.x509.oid import NameOID

START = datetime.datetime(2026, 1, 1, tzinfo=datetime.timezone.utc)
END = datetime.datetime(2028, 1, 1, tzinfo=datetime.timezone.utc)
PEM, DER = s.Encoding.PEM, s.Encoding.DER
PKCS8, TRAD, OPENSSH = s.PrivateFormat.PKCS8, s.PrivateFormat.TraditionalOpenSSL, s.PrivateFormat.OpenSSH
SPKI = s.PublicFormat.SubjectPublicKeyInfo
NONE = s.NoEncryption()
PASSWORD = b"fixture-only-password"

# RFC 3526 group 15, the 3072-bit MODP group.
RFC3526_3072 = int(
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22514A08798E3404DD"
    "EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"
    "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F"
    "83655D23DCA3AD961C62F356208552BB9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B"
    "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF6955817183995497CEA956AE515D2261898FA0510"
    "15728E5A8AAAC42DAD33170D04507A33A85521ABDF1CBA64ECFB850458DBEF0A8AEA71575D060C7DB3970F85A6E1E4C7"
    "ABF5AE8CDB0933D71E8C94E04A25619DCEE3D2261AD2EE6BF12FFA06D98A0864D87602733EC86A64521F2B18177B200C"
    "BBE117577A615D6C770988C0BAD946E208E24FA074E5AB3143DB5BFCE0FD108E4B82D120A93AD2CAFFFFFFFFFFFFFFFF", 16)


def name(label):
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, f"Protocol-Q inventory fixture {label}")])


def cert(subject, public_key, issuer, signing_key, digest, serial, pss=False):
    builder = (x509.CertificateBuilder().subject_name(name(subject)).issuer_name(name(issuer))
               .public_key(public_key).serial_number(serial).not_valid_before(START).not_valid_after(END))
    if pss:
        return builder.sign(signing_key, digest, rsa_padding=padding.PSS(padding.MGF1(digest), padding.PSS.DIGEST_LENGTH))
    return builder.sign(signing_key, digest)


def main(out):
    out = Path(out)
    for sub in ("certs", "keys", "public", "ssh", "stores", "cms", "mixed", "broken"):
        (out / sub).mkdir(parents=True, exist_ok=True)

    def write(rel, data):
        (out / rel).write_bytes(data)

    rsa3072 = rsa.generate_private_key(65537, 3072)
    rsa2048 = rsa.generate_private_key(65537, 2048)
    rsa4096 = rsa.generate_private_key(65537, 4096)
    p384 = ec.generate_private_key(ec.SECP384R1())
    p256 = ec.generate_private_key(ec.SECP256R1())
    absent = ec.generate_private_key(ec.SECP384R1())  # signs two leaves; its certificate is never written
    edk = ed25519.Ed25519PrivateKey.generate()
    md87 = mldsa.MLDSA87PrivateKey.generate()
    md65 = mldsa.MLDSA65PrivateKey.generate()

    roots = {
        "rsa3072": cert("rsa3072 root", rsa3072.public_key(), "rsa3072 root", rsa3072, hashes.SHA384(), 1),
        "rsa2048": cert("rsa2048 root", rsa2048.public_key(), "rsa2048 root", rsa2048, hashes.SHA256(), 2),
        "p384": cert("p384 root", p384.public_key(), "p384 root", p384, hashes.SHA384(), 3),
        "p256": cert("p256 root", p256.public_key(), "p256 root", p256, hashes.SHA256(), 4),
        "ed25519": cert("ed25519 root", edk.public_key(), "ed25519 root", edk, None, 5),
        "mldsa87": cert("mldsa87 root", md87.public_key(), "mldsa87 root", md87, None, 6),
        "mldsa65": cert("mldsa65 root", md65.public_key(), "mldsa65 root", md65, None, 7),
    }
    kem1024 = mlkem.MLKEM1024PrivateKey.generate()
    leaf1024 = cert("mlkem1024 leaf", kem1024.public_key(), "mldsa87 root", md87, None, 8)
    leaf768 = cert("mlkem768 leaf", mlkem.MLKEM768PrivateKey.generate().public_key(), "mldsa87 root", md87, None, 9)
    leaf_by_2048 = cert("p384 leaf A", ec.generate_private_key(ec.SECP384R1()).public_key(), "rsa2048 root", rsa2048, hashes.SHA384(), 10)
    leaf_absent = cert("p384 leaf B", ec.generate_private_key(ec.SECP384R1()).public_key(), "absent issuer", absent, hashes.SHA384(), 11)
    leaf_absent256 = cert("p384 leaf C", ec.generate_private_key(ec.SECP384R1()).public_key(), "absent issuer", absent, hashes.SHA256(), 12)
    pss = cert("rsa4096 pss root", rsa4096.public_key(), "rsa4096 pss root", rsa4096, hashes.SHA384(), 13, pss=True)
    sha512 = cert("rsa3072 sha512 root", rsa3072.public_key(), "rsa3072 sha512 root", rsa3072, hashes.SHA512(), 14)

    write("certs/rsa3072-sha384-root.pem", roots["rsa3072"].public_bytes(PEM))
    write("certs/rsa2048-sha256-root.der", roots["rsa2048"].public_bytes(DER))
    write("certs/p384-sha384-root.pem", roots["p384"].public_bytes(PEM))
    write("certs/p256-sha256-root.pem", roots["p256"].public_bytes(PEM))
    write("certs/ed25519-root.pem", roots["ed25519"].public_bytes(PEM))
    write("certs/mldsa87-root.pem", roots["mldsa87"].public_bytes(PEM))
    write("certs/mldsa65-root.pem", roots["mldsa65"].public_bytes(PEM))
    write("certs/mlkem1024-leaf.pem", leaf1024.public_bytes(PEM))
    write("certs/mlkem768-leaf.pem", leaf768.public_bytes(PEM))
    write("certs/p384-leaf-by-rsa2048.pem", leaf_by_2048.public_bytes(PEM))
    write("certs/p384-leaf-issuer-absent.pem", leaf_absent.public_bytes(PEM))
    write("certs/p384-leaf-sha256-issuer-absent.pem", leaf_absent256.public_bytes(PEM))
    write("certs/rsa4096-pss-sha384-root.pem", pss.public_bytes(PEM))
    write("certs/rsa3072-sha512-root.pem", sha512.public_bytes(PEM))

    write("keys/rsa3072.pkcs8.pem", rsa.generate_private_key(65537, 3072).private_bytes(PEM, PKCS8, NONE))
    write("keys/rsa2048.traditional.pem", rsa.generate_private_key(65537, 2048).private_bytes(PEM, TRAD, NONE))
    write("keys/p384.traditional.pem", ec.generate_private_key(ec.SECP384R1()).private_bytes(PEM, TRAD, NONE))
    write("keys/ed25519.pkcs8.der", ed25519.Ed25519PrivateKey.generate().private_bytes(DER, PKCS8, NONE))
    write("keys/x25519.pkcs8.pem", x25519.X25519PrivateKey.generate().private_bytes(PEM, PKCS8, NONE))
    write("keys/mlkem1024.pkcs8.pem", mlkem.MLKEM1024PrivateKey.generate().private_bytes(PEM, PKCS8, NONE))
    write("keys/mldsa44.pkcs8.der", mldsa.MLDSA44PrivateKey.generate().private_bytes(DER, PKCS8, NONE))
    write("keys/dsa2048.pkcs8.pem", dsa.generate_private_key(2048).private_bytes(PEM, PKCS8, NONE))
    dh_key = dh.DHParameterNumbers(RFC3526_3072, 2).parameters().generate_private_key()
    write("keys/dh3072-rfc3526.pkcs8.pem", dh_key.private_bytes(PEM, PKCS8, NONE))
    write("keys/p384.encrypted-pkcs8.pem",
          ec.generate_private_key(ec.SECP384R1()).private_bytes(PEM, PKCS8, s.BestAvailableEncryption(PASSWORD)))
    write("keys/rsa3072.encrypted-traditional.pem",
          rsa.generate_private_key(65537, 3072).private_bytes(PEM, TRAD, s.BestAvailableEncryption(PASSWORD)))

    write("public/rsa3072.spki.pem", rsa.generate_private_key(65537, 3072).public_key().public_bytes(PEM, SPKI))
    write("public/rsa4096.pkcs1.pem",
          rsa.generate_private_key(65537, 4096).public_key().public_bytes(PEM, s.PublicFormat.PKCS1))
    write("public/p521.spki.der", ec.generate_private_key(ec.SECP521R1()).public_key().public_bytes(DER, SPKI))
    write("public/mldsa87.spki.pem", mldsa.MLDSA87PrivateKey.generate().public_key().public_bytes(PEM, SPKI))
    write("public/ed448.spki.pem", ed448.Ed448PrivateKey.generate().public_key().public_bytes(PEM, SPKI))

    ssh_ed = ed25519.Ed25519PrivateKey.generate()
    ssh_ec = ec.generate_private_key(ec.SECP384R1())
    write("ssh/id_ed25519", ssh_ed.private_bytes(PEM, OPENSSH, NONE))
    write("ssh/id_ed25519.pub", ssh_ed.public_key().public_bytes(s.Encoding.OpenSSH, s.PublicFormat.OpenSSH) + b" fixture\n")
    write("ssh/id_ecdsa_p384", ssh_ec.private_bytes(PEM, OPENSSH, NONE))
    write("ssh/id_ecdsa_p384.pub", ssh_ec.public_key().public_bytes(s.Encoding.OpenSSH, s.PublicFormat.OpenSSH) + b" fixture\n")
    write("ssh/id_rsa3072.pub", rsa.generate_private_key(65537, 3072).public_key().public_bytes(
        s.Encoding.OpenSSH, s.PublicFormat.OpenSSH) + b" fixture\n")
    write("ssh/id_rsa_encrypted", rsa.generate_private_key(65537, 3072).private_bytes(
        PEM, OPENSSH, s.BestAvailableEncryption(PASSWORD)))  # needs the bcrypt module

    write("stores/p384-bundle.p12", pkcs12.serialize_key_and_certificates(b"fixture", p384, roots["p384"], None, NONE))
    write("stores/protected.p12", pkcs12.serialize_key_and_certificates(
        b"fixture", ec.generate_private_key(ec.SECP384R1()), None, None, s.BestAvailableEncryption(PASSWORD)))
    write("stores/java-truststore.jks", pkcs12.serialize_java_truststore(
        [pkcs12.PKCS12Certificate(roots["rsa3072"], b"fixture")], NONE))
    keytool = shutil.which("keytool")
    if not keytool:
        sys.exit("keytool (JDK) is required for stores/legacy.jks")
    with tempfile.TemporaryDirectory() as tmp:
        der = Path(tmp) / "root.der"
        der.write_bytes(roots["p256"].public_bytes(DER))
        store = Path(tmp) / "legacy.jks"
        subprocess.run([keytool, "-importcert", "-noprompt", "-storetype", "JKS", "-keystore", str(store),
                        "-storepass", PASSWORD.decode(), "-alias", "fixture", "-file", str(der)],
                       check=True, capture_output=True)
        write("stores/legacy.jks", store.read_bytes())

    write("cms/mldsa-chain.p7b", pkcs7.serialize_certificates([roots["mldsa87"], leaf1024], PEM))
    write("cms/rsa-p384.p7b.der", pkcs7.serialize_certificates([roots["rsa3072"], roots["p384"]], DER))

    write("mixed/bundle.pem", roots["p384"].public_bytes(PEM)
          + ed25519.Ed25519PrivateKey.generate().private_bytes(PEM, PKCS8, NONE)
          + mlkem.MLKEM1024PrivateKey.generate().public_key().public_bytes(PEM, SPKI))

    write("broken/garbage-cert.pem", b"-----BEGIN CERTIFICATE-----\nTm90IGEgY2VydGlmaWNhdGUu\n-----END CERTIFICATE-----\n")
    write("broken/truncated.der", roots["rsa2048"].public_bytes(DER)[:200])
    write("notes.txt", b"Plain text with no key material. The inventory must not count this file.\n")


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "fixtures/inventory")
