"""CSR verification (docs/PLAN.md §5.2, §8.5) on the proved driver's `verifycsr`
(`pki_csr::verify_csr` through I1's `verify_csr_sig`), with CSRs made by B's driver through I1,
by OpenSSL 3.5.5, and by changing either here. Each refusal must have its kind.

Run: python3 -I tests/csr.py. Needs bazel-bin/cli/pkicli and testdata/chain2. Exits 0 only if
every check passes.
"""

import hashlib
import os
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
DRIVER = os.path.join(ROOT, "bazel-bin", "cli", "pkicli")
failures = []


def check(cond, what):
    print(("ok   " if cond else "FAIL ") + what)
    if not cond:
        failures.append(what)


def verify(der, name="example.test", keys=()):
    line = "verifycsr %s %s %s\n" % (der.hex(), name, ",".join(k.hex() for k in keys) or "-")
    p = subprocess.run([DRIVER], input=line.encode(), capture_output=True)
    return p.stdout.decode().strip()


def length_octets(n):
    return bytes([n]) if n < 128 else bytes([0x81, n]) if n < 256 else bytes([0x82, n >> 8, n & 255])


def tlv(tag, c):
    return bytes([tag]) + length_octets(len(c)) + c


def hdr(d, at):
    n = d[at + 1]
    if n < 128:
        return at + 2, n
    k = n & 127
    return at + 2 + k, int.from_bytes(d[at + 2 : at + 2 + k], "big")


def parts(csr):
    """CRI, algorithm TLV and signature of a CSR, by an independent reading."""
    s, _ = hdr(csr, 0)
    cs, cn = hdr(csr, s)
    cri = csr[s : cs + cn]
    a_s, a_n = hdr(csr, cs + cn)
    alg = csr[cs + cn : a_s + a_n]
    b_s, b_n = hdr(csr, a_s + a_n)
    return cri, alg, csr[b_s + 1 : b_s + b_n]


def openssl(*args):
    return subprocess.run(["openssl"] + list(args), capture_output=True)


def main():
    d = tempfile.mkdtemp(prefix="rattle-pki-csr-")
    path = lambda n: os.path.join(d, n)
    b_csr = open(os.path.join(ROOT, "testdata", "chain2", "csr.der"), "rb").read()
    cri, alg, sig = parts(b_csr)
    key = cri[31 : 31 + 1952]
    check(verify(b_csr) == "valid", "B's CSR (made through I1) verifies for example.test")
    check(verify(b_csr, "other.test") == "namemismatch", "another order name: namemismatch")
    check(verify(b_csr, "Example.test") == "namemismatch", "the order name compared exactly (Example.test): namemismatch")
    check(verify(b_csr, keys=[key]) == "keyprohibited", "the CSR key prohibited (an account key): keyprohibited")
    other = bytes(1952)
    check(verify(b_csr, keys=[other, b"\x01" * 2592, key]) == "keyprohibited", "the CSR key among other prohibited keys: keyprohibited")
    check(verify(b_csr, keys=[other, b"\x01" * 2592]) == "valid", "other prohibited keys only: valid")
    flipped = bytearray(b_csr)
    flipped[-1] ^= 1
    check(verify(bytes(flipped)) == "badsignature", "one signature octet changed: badsignature")
    cri2 = bytearray(cri)
    cri2[40] ^= 1  # inside the key: the CRI is well formed, the signature no longer covers it
    check(verify(tlv(0x30, bytes(cri2) + alg + tlv(3, b"\x00" + sig))) == "badsignature", "one key octet changed: badsignature")
    check(verify(b_csr + b"\x00") == "malformed", "a trailing octet: malformed")
    check(verify(b_csr[:-1]) == "malformed", "truncated: malformed")
    body = cri + alg + tlv(3, b"\x00" + sig)
    check(verify(b"\x30\x83\x00" + len(body).to_bytes(2, "big") + body) == "malformed", "a non-minimal length: malformed")
    check(verify(tlv(0x30, cri + bytes.fromhex("300d06096086480165030403120500") + tlv(3, b"\x00" + sig))) == "malformed", "parameters in the signature algorithm (RFC 9881): malformed")
    spki_alg = bytes.fromhex("300b0609608648016503040312")
    i = cri.index(spki_alg)
    cri_params = cri[:i] + bytes.fromhex("300d06096086480165030403120500") + cri[i + 13 :]
    # Rebuild the lengths of the CRI and its SPKI after the 2-octet insertion.
    def rebuild_cri(inner_after_version_subject):
        return tlv(0x30, cri_body_prefix + inner_after_version_subject)
    s0, _ = hdr(cri, 0)
    cri_body_prefix = cri[s0 : s0 + 5]  # 02 01 00 30 00
    spki_at = s0 + 5
    ss, sn = hdr(cri, spki_at)
    spki_body = cri[ss : ss + sn]
    attrs = cri[ss + sn :]
    new_spki = tlv(0x30, bytes.fromhex("300d06096086480165030403120500") + spki_body[13:])
    check(verify(tlv(0x30, tlv(0x30, cri_body_prefix + new_spki + attrs) + alg + tlv(3, b"\x00" + sig))) == "unsupported", "parameters in the CSR's SPKI algorithm: unsupported")
    check(verify(tlv(0x30, cri + alg + tlv(3, b"\x01" + sig))) == "malformed", "unused-bits octet 1: malformed")

    # OpenSSL's own CSRs, with the fixture leaf key.
    seed = hashlib.shake_256(b"rattle-pki fixture leaf" + bytes(8)).hexdigest(32)
    openssl("genpkey", "-algorithm", "ML-DSA-65", "-pkeyopt", "hexseed:" + seed, "-out", path("leaf.key"))
    openssl("genpkey", "-algorithm", "ML-DSA-87", "-out", path("k87.key"))
    cnf = path("req.cnf")
    open(cnf, "w").write("[req]\ndistinguished_name=dn\n[dn]\n")

    def ossl_csr(name, subj="/", ext=(), keyfile="leaf.key"):
        args = ["req", "-new", "-key", path(keyfile), "-subj", subj, "-outform", "DER", "-out", path(name), "-config", cnf]
        for e in ext:
            args += ["-addext", e]
        p = openssl(*args)
        return open(path(name), "rb").read() if p.returncode == 0 else None

    c = ossl_csr("o1.der", ext=["subjectAltName=critical,DNS:example.test"])
    check(c is not None and verify(c) == "valid", "OpenSSL CSR, critical SAN: valid")
    check(c is not None and c[: len(c) - 3309 - 0] and parts(c)[0] == cri, "OpenSSL's CRI equals B's (same key, critical SAN)")
    c = ossl_csr("o2.der", ext=["subjectAltName=DNS:example.test"])
    check(c is not None and verify(c) == "valid", "OpenSSL CSR, non-critical SAN: valid")
    c = ossl_csr("o3.der", ext=["subjectAltName=critical,DNS:example.test", "basicConstraints=critical,CA:TRUE"])
    check(c is not None and verify(c) == "unsupported", "a requested basicConstraints CA:TRUE: unsupported")
    c = ossl_csr("o4.der", ext=["subjectAltName=critical,DNS:example.test", "keyUsage=critical,keyCertSign"])
    check(c is not None and verify(c) == "unsupported", "a requested keyUsage: unsupported")
    c = ossl_csr("o5.der", subj="/CN=example.test", ext=["subjectAltName=DNS:example.test"])
    check(c is not None and verify(c) == "unsupported", "a non-empty subject: unsupported")
    c = ossl_csr("o6.der", ext=["subjectAltName=critical,DNS:example.test,DNS:www.example.test"])
    check(c is not None and verify(c) == "unsupported", "two dNSNames: unsupported")
    for bad, what in (("Example.test", "upper case"), ("*.example.test", "a wildcard"), ("xn--a.test", "an A-label"), ("example.123", "an all-digit last label"), ("a" * 64 + ".test", "a 64-octet label"), ("example.test.", "a trailing dot")):
        c = ossl_csr("o7.der", ext=["subjectAltName=critical,DNS:" + bad])
        check(c is not None and verify(c, bad) == "unsupported", "CSR name with %s (%s): unsupported" % (what, bad))
    c = ossl_csr("o8.der", ext=["subjectAltName=critical,IP:127.0.0.1"])
    check(c is not None and verify(c) == "unsupported", "an iPAddress SAN: unsupported")
    c = ossl_csr("o9.der", ext=["subjectAltName=critical,DNS:example.test"], keyfile="k87.key")
    check(c is not None and verify(c) == "unsupported", "an ML-DSA-87 CSR: unsupported")
    def at_fill(n, der):
        line = "verifycsrlog %d %s example.test\n" % (n, der.hex())
        return subprocess.run([DRIVER], input=line.encode(), capture_output=True).stdout.decode().strip()

    check(at_fill(0, b_csr) == "valid 00001", "an empty log: valid, one CsrSelf entry")
    check(at_fill(255, b_csr) == "valid 00256", "255 before: valid, the log exactly full")
    check(at_fill(256, b_csr) == "logfull 00256", "256 before: LogFull, nothing appended")
    check(at_fill(255, bytes(flipped)) == "badsignature 00256", "255 before, bad signature: BadSignature with its entry")
    check(at_fill(256, b_csr + b"\x00") == "refused 00256", "256 before, malformed: the structural refusal comes first, log unchanged")
    print("%d failure(s)" % len(failures))
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
