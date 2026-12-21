"""The offline mixed chain made entirely by B's proved driver through I1 (docs/PLAN.md §7 M3,
first half): `chain T0 RUN example.test` generates the four keys with the shared crate's
`generate_*` from FixtureEntropy, prepares each TBS with pki_x509, signs it with
`sign_tbs_root`/`sign_tbs_intermediate` and assembles it with pki_api, and builds the leaf key's
CSR with `pki_api::build_csr`. OpenSSL 3.5.5 then parses and verifies all of it, and OpenSSL's own
ML-DSA key generation from the same fixture seeds must give the same public keys.

Run: python3 -I tests/i1_chain.py [--keep DIR]. Exits 0 only if every check passes.
"""

import base64
import calendar
import hashlib
import os
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
DRIVER = os.path.join(ROOT, "bazel-bin", "cli", "pkicli")
RUN = "0123456789abcdef"
T0 = calendar.timegm((2026, 12, 20, 12, 0, 0))
failures = []


def check(cond, what):
    print(("ok   " if cond else "FAIL ") + what)
    if not cond:
        failures.append(what)


def openssl(*args, ok=False):
    return subprocess.run(["openssl"] + list(args), capture_output=True, check=ok)


def pem(der, label):
    b = base64.b64encode(der).decode()
    return "-----BEGIN %s-----\n%s\n-----END %s-----\n" % (label, "\n".join(b[i : i + 64] for i in range(0, len(b), 64)), label)


def fixture_seed(name):
    """FixtureEntropy's first draw: SHAKE-256(name ‖ 0 as 8 octets, little-endian)[0:32]."""
    return hashlib.shake_256(name.encode() + (0).to_bytes(8, "little")).digest(32)


def main():
    keep = sys.argv[2] if len(sys.argv) == 3 and sys.argv[1] == "--keep" else None
    d = keep or tempfile.mkdtemp(prefix="rattle-pki-i1-")
    os.makedirs(d, exist_ok=True)
    path = lambda n: os.path.join(d, n)
    check(openssl("version").stdout.decode().startswith("OpenSSL 3.5.5 "), "OpenSSL 3.5.5")
    p = subprocess.run([DRIVER], input=("chain %d %s example.test\n" % (T0, RUN)).encode(), capture_output=True)
    parts = p.stdout.decode().split()
    check(p.returncode == 0 and len(parts) == 5, "driver chain: five objects, exit 0")
    if len(parts) != 5:
        return 1
    names = ("root", "int", "boot", "leaf", "csr")
    der = dict(zip(names, (bytes.fromhex(x) for x in parts)))
    for k in names:
        open(path(k + ".der"), "wb").write(der[k])
        open(path(k + ".pem"), "w").write(pem(der[k], "CERTIFICATE REQUEST" if k == "csr" else "CERTIFICATE"))
        print("size %-4s %d octets" % (k, len(der[k])))
    for k in ("root", "int", "boot", "leaf"):
        check(openssl("x509", "-in", path(k + ".pem"), "-noout", "-text").returncode == 0, "openssl x509 -text parses " + k)
    r = openssl("req", "-in", path("csr.pem"), "-verify", "-noout")
    check(r.returncode == 0 and b"verify OK" in (r.stdout + r.stderr), "openssl req -verify accepts the CSR signed through sign_csr")

    def verify(leaf, at, host):
        return openssl("verify", "-x509_strict", "-purpose", "sslserver", "-no-CApath", "-no-CAstore", "-CAfile", path("root.pem"),
                       "-untrusted", path("int.pem"), "-attime", str(at), "-verify_hostname", host, path(leaf + ".pem")).returncode

    check(verify("leaf", T0, "example.test") == 0, "openssl verify: root(87) -> intermediate(87) -> example.test leaf(65), strict, sslserver")
    check(verify("boot", T0, "cat.test") == 0, "openssl verify: the cat.test bootstrap leaf")
    check(verify("leaf", T0 + 86401, "example.test") != 0, "openssl verify refuses after notAfter")
    check(verify("leaf", T0, "other.test") != 0, "openssl verify refuses another hostname")
    # Keys: OpenSSL's ML-DSA KeyGen from the fixture seeds gives the keys in the certificates.
    for role, alg, cert, size in (("root", "ML-DSA-87", "root", 2592), ("int", "ML-DSA-87", "int", 2592), ("boot", "ML-DSA-65", "boot", 1952), ("leaf", "ML-DSA-65", "leaf", 1952)):
        seed = fixture_seed("rattle-pki fixture " + role).hex()
        openssl("genpkey", "-algorithm", alg, "-pkeyopt", "hexseed:" + seed, "-out", path(role + ".key"), ok=True)
        spki = openssl("pkey", "-in", path(role + ".key"), "-pubout", "-outform", "DER", ok=True).stdout
        cert_spki = openssl("x509", "-in", path(cert + ".pem"), "-noout", "-pubkey").stdout
        open(path(role + ".pub.pem"), "wb").write(cert_spki)
        cert_der = openssl("pkey", "-pubin", "-in", path(role + ".pub.pem"), "-outform", "DER", ok=True).stdout
        check(spki == cert_der and len(spki) == size + (22 if size == 2592 else 22), "%s key = OpenSSL KeyGen of the fixture seed (%d octets)" % (role, size))
    # Serials as allocated: root 1 and intermediate 2 (root's domain), bootstrap 1 and leaf 2 (intermediate's).
    for k, n in (("root", 1), ("int", 2), ("boot", 1), ("leaf", 2)):
        s = openssl("x509", "-in", path(k + ".pem"), "-noout", "-serial").stdout.decode().strip()
        check(s == "serial=%02X" % n, "%s serial %d (%s)" % (k, n, s))
    # The largest CSR (B-R3 finding 8): a 253-octet canonical name, through the driver in its own
    # process. build_csr proves length ≤ 5,617 (Ir.csr-max); this one has exactly that length,
    # and OpenSSL verifies it and the 253-octet-name leaf.
    big = ".".join(["a" * 63, "b" * 63, "c" * 63, "d" * 61])
    p = subprocess.run([DRIVER], input=("chain %d %s %s\n" % (T0, RUN, big)).encode(), capture_output=True)
    parts = p.stdout.decode().split()
    check(len(big) == 253 and p.returncode == 0 and len(parts) == 5, "driver chain for a 253-octet name: five objects, exit 0")
    if len(parts) == 5:
        big_der = dict(zip(names, (bytes.fromhex(x) for x in parts)))
        for k in ("int", "leaf", "csr"):
            open(path("big-" + k + ".pem"), "w").write(pem(big_der[k], "CERTIFICATE REQUEST" if k == "csr" else "CERTIFICATE"))
        print("size big-csr %d octets, big-leaf %d octets" % (len(big_der["csr"]), len(big_der["leaf"])))
        check(len(big_der["csr"]) == 5617, "the 253-octet-name CSR from build_csr: exactly 5,617 octets, the proved maximum")
        r = openssl("req", "-in", path("big-csr.pem"), "-verify", "-noout")
        check(r.returncode == 0 and b"verify OK" in (r.stdout + r.stderr), "openssl req -verify accepts the 5,617-octet CSR")
        open(path("big-root.pem"), "w").write(pem(big_der["root"], "CERTIFICATE"))
        r = openssl("verify", "-x509_strict", "-purpose", "sslserver", "-no-CApath", "-no-CAstore", "-CAfile", path("big-root.pem"),
                    "-untrusted", path("big-int.pem"), "-attime", str(T0), "-verify_hostname", big, path("big-leaf.pem"))
        check(r.returncode == 0 and len(big_der["leaf"]) <= 8192, "openssl verify: the 253-octet-name leaf (%d octets)" % len(big_der["leaf"]))
    print("files in", d)
    print("%d failure(s)" % len(failures))
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
