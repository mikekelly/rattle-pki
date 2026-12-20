"""The interim encoder checkpoint (docs/PLAN.md §7 M1, §8.1–8.4).

B's proved driver writes the TBSCertificates of a root (ML-DSA-87), an intermediate (ML-DSA-87),
an `example.test` leaf and the `cat.test` bootstrap leaf (ML-DSA-65), and a CSR's
CertificationRequestInfo; OpenSSL 3.5.5 signs those exact octets as an external signer (pre-I1,
`pkeyutl -sign -rawin`, empty context, deterministic for reproducible fixtures); the driver
assembles each certificate and the CSR. OpenSSL then parses each object and verifies the chain,
and builds the same certificates itself from a configuration matching PLAN §3, whose TBS octets
must equal B's.

Run: python3 -I tests/offline_chain.py [--keep DIR]. Needs bazel-bin/cli/pkicli (tools/b build
//cli:pkicli) and OpenSSL 3.5.5 on PATH. Keys come from public fixture seeds; nothing secret is
recorded. Prints a summary and exits 0 only if every check passes.
"""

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
DNS = "example.test"
BOOT_DNS = "cat.test"

failures = []


def check(cond, what):
    print(("ok   " if cond else "FAIL ") + what)
    if not cond:
        failures.append(what)


def run(args, data=None, ok=True):
    p = subprocess.run(args, input=data, capture_output=True)
    if ok and p.returncode != 0:
        raise SystemExit("command failed: %s\n%s" % (" ".join(args), p.stderr.decode(errors="replace")))
    return p


def openssl(*args, data=None, ok=True):
    return run(["openssl"] + list(args), data=data, ok=ok)


def seed(name):
    return hashlib.shake_256(("rattle-pki fixture " + name).encode()).hexdigest(32)


def driver(lines):
    p = run([DRIVER], data=("\n".join(lines) + "\n").encode())
    out = p.stdout.decode().split("\n")
    return out[: len(lines)]


def utc_text(t):
    import time

    g = time.gmtime(t)
    return "%02d%02d%02d%02d%02d%02dZ" % (g.tm_year % 100, g.tm_mon, g.tm_mday, g.tm_hour, g.tm_min, g.tm_sec)


def tlv(data, at=0):
    """A test-side DER reader (independent of B's): tag, contents start, contents end."""
    tag = data[at]
    n = data[at + 1]
    at += 2
    if n & 0x80:
        k = n & 0x7F
        n = int.from_bytes(data[at : at + k], "big")
        at += k
    return tag, at, at + n


def tbs_of(cert):
    _, s, _ = tlv(cert)
    _, cs, ce = tlv(cert, s)
    return cert[s:ce]


def pem(der, label):
    import base64

    b = base64.b64encode(der).decode()
    return "-----BEGIN %s-----\n%s\n-----END %s-----\n" % (label, "\n".join(b[i : i + 64] for i in range(0, len(b), 64)), label)


def main():
    keep = None
    if len(sys.argv) == 3 and sys.argv[1] == "--keep":
        keep = sys.argv[2]
    version = openssl("version").stdout.decode().strip()
    check(version.startswith("OpenSSL 3.5.5 "), "OpenSSL version: " + version)
    d = keep or tempfile.mkdtemp(prefix="rattle-pki-chain-")
    os.makedirs(d, exist_ok=True)
    path = lambda n: os.path.join(d, n)

    keys = {}
    for role, alg in (("root", "ML-DSA-87"), ("int", "ML-DSA-87"), ("leaf", "ML-DSA-65"), ("boot", "ML-DSA-65")):
        openssl("genpkey", "-algorithm", alg, "-pkeyopt", "hexseed:" + seed(role), "-out", path(role + ".key"))
        spki = openssl("pkey", "-in", path(role + ".key"), "-pubout", "-outform", "DER").stdout
        keys[role] = spki[-(2592 if alg == "ML-DSA-87" else 1952) :]
        open(path(role + ".pub.pem"), "wb").write(openssl("pkey", "-in", path(role + ".key"), "-pubout").stdout)

    def sign(role, msg):
        open(path("msg.bin"), "wb").write(msg)
        openssl("pkeyutl", "-sign", "-rawin", "-inkey", path(role + ".key"), "-in", path("msg.bin"), "-out", path("sig.bin"), "-pkeyopt", "deterministic:1")
        return open(path("sig.bin"), "rb").read()

    rootname, intname, rootid, intid = driver(
        ["rootname " + RUN, "intname " + RUN, "ski " + keys["root"].hex(), "ski " + keys["int"].hex()]
    )
    check(rootid == hashlib.sha384(keys["root"]).hexdigest()[:40], "root SKI = first 20 octets of SHA-384(key) (hashlib)")
    check(intid == hashlib.sha384(keys["int"]).hexdigest()[:40], "intermediate SKI = first 20 octets of SHA-384(key) (hashlib)")
    nb, na = T0 - 60, T0 + 86400
    root_tbs, int_tbs, leaf_tbs, boot_tbs, cri = driver(
        [
            "root %s 1 %d %s" % (RUN, T0, keys["root"].hex()),
            "int %s %s %d %d %s 2 %d %s" % (rootname, rootid, nb, na, RUN, T0, keys["int"].hex()),
            "leaf %s %s %d %d 2 %d %s %s" % (intname, intid, nb, na, T0, keys["leaf"].hex(), DNS),
            "leaf %s %s %d %d 1 %d %s %s" % (intname, intid, nb, na, T0, keys["boot"].hex(), BOOT_DNS),
            "cri %s 1 %s" % (keys["leaf"].hex(), DNS),
        ]
    )
    tbs = {k: bytes.fromhex(v) for k, v in (("root", root_tbs), ("int", int_tbs), ("leaf", leaf_tbs), ("boot", boot_tbs))}
    signer = {"root": "root", "int": "root", "leaf": "int", "boot": "int"}
    lines = ["cert 87 %s %s" % (tbs[k].hex(), sign(signer[k], tbs[k]).hex()) for k in ("root", "int", "leaf", "boot")]
    cri = bytes.fromhex(cri)
    lines.append("csr %s %s" % (cri.hex(), sign("leaf", cri).hex()))
    out = driver(lines)
    der = {k: bytes.fromhex(v) for k, v in zip(("root", "int", "leaf", "boot", "csr"), out)}
    for k, label in (("root", "CERTIFICATE"), ("int", "CERTIFICATE"), ("leaf", "CERTIFICATE"), ("boot", "CERTIFICATE"), ("csr", "CERTIFICATE REQUEST")):
        open(path(k + ".der"), "wb").write(der[k])
        open(path(k + ".pem"), "w").write(pem(der[k], label))
        print("size %-4s %d octets" % (k, len(der[k])))
    for k in ("root", "int", "leaf", "boot"):
        p = openssl("x509", "-in", path(k + ".der"), "-inform", "DER", "-noout", "-text", ok=False)
        check(p.returncode == 0, "openssl x509 -text parses " + k)
        if k == "leaf":
            txt = p.stdout.decode()
            check("DNS:example.test" in txt and "critical" in txt, "leaf text shows the critical SAN example.test")
    p = openssl("req", "-in", path("csr.der"), "-inform", "DER", "-verify", "-noout", "-text", ok=False)
    check(p.returncode == 0 and b"verify OK" in (p.stdout + p.stderr), "openssl req -verify accepts B's CSR")

    def verify(leaf, at, host, extra=()):
        return openssl(
            "verify", "-x509_strict", "-purpose", "sslserver", "-no-CApath", "-no-CAstore",
            "-CAfile", path("root.pem"), "-untrusted", path("int.pem"), "-attime", str(at),
            "-verify_hostname", host, *extra, path(leaf + ".pem"), ok=False,
        )

    check(verify("leaf", T0, DNS).returncode == 0, "openssl verify -x509_strict sslserver example.test at t0")
    check(verify("leaf", nb, DNS).returncode == 0, "openssl verify at notBefore (inclusive)")
    check(verify("leaf", na - 1, DNS).returncode == 0, "openssl verify at notAfter - 1")
    # Measured peer behaviour, not a check of B: RFC 5280 §4.1.2.5 makes notAfter inclusive,
    # but OpenSSL 3.5.5's X509_cmp_time counts a time equal to notAfter as expired.
    at_na = verify("leaf", na, DNS).returncode == 0
    print("note OpenSSL 3.5.5 at exactly notAfter: %s (RFC 5280: inclusive)" % ("accepts" if at_na else "refuses"))
    check(verify("leaf", na + 1, DNS).returncode != 0, "openssl verify refuses at notAfter + 1 (expired)")
    check(verify("leaf", nb - 1, DNS).returncode != 0, "openssl verify refuses at notBefore - 1")
    check(verify("leaf", T0, "other.test").returncode != 0, "openssl verify refuses hostname other.test")
    check(verify("boot", T0, BOOT_DNS).returncode == 0, "openssl verify the cat.test bootstrap leaf")
    check(verify("boot", T0, DNS).returncode != 0, "openssl verify refuses the bootstrap leaf for example.test")

    # The encoder differential: OpenSSL builds the same certificates; its TBS must equal B's.
    def ext_file(name, body):
        open(path(name), "w").write(body)
        return path(name)

    colon = lambda h: ":".join(h[i : i + 2] for i in range(0, len(h), 2)).upper()
    ext_file("root.cnf", "[v3]\nbasicConstraints=critical,CA:TRUE,pathlen:1\nkeyUsage=critical,keyCertSign,cRLSign\nsubjectKeyIdentifier=%s\nauthorityKeyIdentifier=none\n" % colon(rootid))
    ext_file("int.cnf", "[v3]\nbasicConstraints=critical,CA:TRUE,pathlen:0\nkeyUsage=critical,keyCertSign,cRLSign\nsubjectKeyIdentifier=%s\nauthorityKeyIdentifier=keyid:always\n" % colon(intid))
    ext_file("leaf.cnf", "[v3]\nbasicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=critical,DNS:%s\nsubjectKeyIdentifier=none\nauthorityKeyIdentifier=keyid:always\n" % DNS)
    nbt, nat = utc_text(nb), utc_text(na)
    common = ["-not_before", nbt, "-not_after", nat, "-extensions", "v3", "-outform", "DER"]
    openssl("x509", "-new", "-subj", "/CN=rattle-cat test root " + RUN, "-key", path("root.key"), "-set_serial", "1", "-extfile", path("root.cnf"), "-out", path("o-root.der"), *common)
    openssl("x509", "-in", path("o-root.der"), "-inform", "DER", "-out", path("o-root.pem"))
    openssl("x509", "-new", "-subj", "/CN=rattle-cat test intermediate " + RUN, "-force_pubkey", path("int.pub.pem"), "-CA", path("o-root.pem"), "-CAkey", path("root.key"), "-set_serial", "2", "-extfile", path("int.cnf"), "-out", path("o-int.der"), *common)
    openssl("x509", "-in", path("o-int.der"), "-inform", "DER", "-out", path("o-int.pem"))
    openssl("x509", "-new", "-subj", "/", "-force_pubkey", path("leaf.pub.pem"), "-CA", path("o-int.pem"), "-CAkey", path("int.key"), "-set_serial", "2", "-extfile", path("leaf.cnf"), "-out", path("o-leaf.der"), *common)
    for k in ("root", "int", "leaf"):
        o = open(path("o-" + k + ".der"), "rb").read()
        same = tbs_of(o) == tbs[k]
        check(same, "OpenSSL's %s TBS equals B's, octet for octet (%d octets)" % (k, len(tbs[k])))
        if not same:
            open(path("o-" + k + ".tbs"), "wb").write(tbs_of(o))
            open(path("b-" + k + ".tbs"), "wb").write(tbs[k])
    # OpenSSL's own CSR with the profile's content: its CRI must equal B's.
    openssl("req", "-new", "-key", path("leaf.key"), "-subj", "/", "-addext", "subjectAltName=critical,DNS:" + DNS, "-outform", "DER", "-out", path("o-csr.der"), "-config", ext_file("req.cnf", "[req]\ndistinguished_name=dn\n[dn]\n"))
    o = open(path("o-csr.der"), "rb").read()
    check(tbs_of(o) == cri, "OpenSSL's CSR CertificationRequestInfo equals B's (%d octets)" % len(cri))
    print("files in", d)
    print("%d failure(s)" % len(failures))
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
