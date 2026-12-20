"""The CA side of a finalize through I1 (`issue CSR T0 RUN DNS` on the proved driver:
`verify_csr`, `prepare_leaf`, `issue_by_intermediate` after the fixture bootstrap): a CSR made by
OpenSSL 3.5.5 with its own fresh ML-DSA-65 key goes in, B's certificate comes out, and OpenSSL
verifies it against B's root for the CSR's name. The leaf's key is the CSR's; its extensions are
the profile's whatever the CSR asked; CSRs that ask for more are refused.

Run: python3 -I tests/issue.py. Exits 0 only if every check passes.
"""

import base64
import calendar
import os
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
DRIVER = os.path.join(os.path.dirname(HERE), "bazel-bin", "cli", "pkicli")
T0 = calendar.timegm((2026, 12, 20, 12, 0, 0))
failures = []


def check(cond, what):
    print(("ok   " if cond else "FAIL ") + what)
    if not cond:
        failures.append(what)


def pem(der, label="CERTIFICATE"):
    b = base64.b64encode(der).decode()
    return "-----BEGIN %s-----\n%s\n-----END %s-----\n" % (label, "\n".join(b[i : i + 64] for i in range(0, len(b), 64)), label)


def openssl(*args):
    return subprocess.run(["openssl"] + list(args), capture_output=True)


def header(d, at):
    """(contents start, contents length) of the TLV at `at` (test-side reader)."""
    n = d[at + 1]
    if n < 128:
        return at + 2, n
    k = n & 127
    return at + 2 + k, int.from_bytes(d[at + 2 : at + 2 + k], "big")


def tbs_and_signature(cert):
    """The TBSCertificate TLV and the signatureValue octets of a certificate (independent reading)."""
    s, _ = header(cert, 0)
    ts, tn = header(cert, s)
    a_s, a_n = header(cert, ts + tn)
    b_s, b_n = header(cert, a_s + a_n)
    assert cert[b_s] == 0
    return cert[s : ts + tn], cert[b_s + 1 : b_s + b_n]


def issue(csr, dns="example.test"):
    p = subprocess.run([DRIVER], input=("issue %s %d 0123456789abcdef %s\n" % (csr.hex(), T0, dns)).encode(), capture_output=True)
    return p.stdout.decode().split()


def main():
    d = tempfile.mkdtemp(prefix="rattle-pki-issue-")
    path = lambda n: os.path.join(d, n)
    open(path("req.cnf"), "w").write("[req]\ndistinguished_name=dn\n[dn]\n")
    openssl("genpkey", "-algorithm", "ML-DSA-65", "-out", path("k.key"))

    def csr(name, ext):
        args = ["req", "-new", "-key", path("k.key"), "-subj", "/", "-outform", "DER", "-out", path(name), "-config", path("req.cnf")]
        for e in ext:
            args += ["-addext", e]
        openssl(*args)
        return open(path(name), "rb").read()

    out = issue(csr("a.der", ["subjectAltName=critical,DNS:example.test"]))
    check(len(out) == 6 and out[3] == "00002" and out[4] == "00001", "OpenSSL's CSR (fresh key) accepted; root, intermediate and leaf returned; the leaf at serial 2, its Sign entry at index 1 of the finalize's own log (after the CSR's Verify entry)")
    if len(out) == 6:
        root, inter, leaf = (bytes.fromhex(x) for x in out[:3])
        tbs, sig = tbs_and_signature(leaf)
        check(out[5] == sig.hex() and len(sig) == 4627, "signature(): the leaf's signatureValue octets (4,627)")
        open(path("tbs.der"), "wb").write(tbs)
        open(path("sig.bin"), "wb").write(bytes.fromhex(out[5]))
        open(path("int.pem"), "w").write(pem(inter))
        openssl("x509", "-in", path("int.pem"), "-noout", "-pubkey", "-out", path("int.pub"))
        v = openssl("pkeyutl", "-verify", "-rawin", "-pubin", "-inkey", path("int.pub"), "-in", path("tbs.der"), "-sigfile", path("sig.bin"))
        check(v.returncode == 0, "OpenSSL verifies signature() over the leaf's TBS under the intermediate's key")
        for n, der in (("root", root), ("int", inter), ("leaf", leaf)):
            open(path(n + ".pem"), "w").write(pem(der))
        v = openssl("verify", "-x509_strict", "-purpose", "sslserver", "-no-CApath", "-no-CAstore", "-CAfile", path("root.pem"), "-untrusted", path("int.pem"), "-attime", str(T0), "-verify_hostname", "example.test", path("leaf.pem"))
        check(v.returncode == 0, "OpenSSL verifies B's issued leaf (strict, sslserver, example.test)")
        cert_key = openssl("x509", "-in", path("leaf.pem"), "-noout", "-pubkey").stdout
        csr_key = openssl("pkey", "-in", path("k.key"), "-pubout").stdout
        check(cert_key == csr_key, "the leaf's key is the CSR's key")
        txt = openssl("x509", "-in", path("leaf.pem"), "-noout", "-text").stdout.decode()
        check("CA:FALSE" in txt and "Digital Signature" in txt and "TLS Web Server Authentication" in txt, "the leaf has the profile's extensions (CA:FALSE, digitalSignature, serverAuth)")
        check(openssl("x509", "-in", path("leaf.pem"), "-noout", "-serial").stdout.decode().strip() == "serial=02", "the leaf takes the intermediate's serial 2 (1 went to the bootstrap leaf)")
    # The request's criticality is not copied, and requests for more are refused.
    out = issue(csr("b.der", ["subjectAltName=DNS:example.test"]))
    if len(out) == 6:
        open(path("leaf2.pem"), "w").write(pem(bytes.fromhex(out[2])))
        txt = openssl("x509", "-in", path("leaf2.pem"), "-noout", "-text").stdout.decode()
    check(len(out) == 6 and "X509v3 Subject Alternative Name: critical" in txt, "a non-critical SAN request: issued with the profile's critical SAN")
    check(issue(csr("c.der", ["subjectAltName=critical,DNS:example.test", "basicConstraints=critical,CA:TRUE"])) == ["badcsr"], "a CSR asking for CA:TRUE: refused")
    check(issue(csr("d.der", ["subjectAltName=critical,DNS:other.test"])) == ["badcsr"], "a CSR for another name: refused")
    print("%d failure(s)" % len(failures))
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
