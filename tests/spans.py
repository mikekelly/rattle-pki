"""Signed-span extraction (docs/PLAN.md §6.4) on the proved driver's `split`, against an
independent reading here and against OpenSSL 3.5.5's signature verification over the span.

Run: python3 -I tests/spans.py. Needs bazel-bin/cli/pkicli and testdata/chain1 (tests/offline_chain.py
regenerates it). Every check prints ok/FAIL; exits 0 only if all pass.
"""

import hashlib
import os
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
DRIVER = os.path.join(ROOT, "bazel-bin", "cli", "pkicli")
DATA = os.path.join(ROOT, "testdata", "chain1")
failures = []


def check(cond, what):
    print(("ok   " if cond else "FAIL ") + what)
    if not cond:
        failures.append(what)


def driver(lines):
    p = subprocess.run([DRIVER], input=("\n".join(lines) + "\n").encode(), capture_output=True)
    return p.stdout.decode().split("\n")[: len(lines)]


def split(der):
    out = driver(["split " + der.hex()])[0]
    if out == "invalid":
        return None
    a, b, alg, c = (int(x) for x in out.split())
    return a, b, alg, c


def length_octets(n):
    if n < 128:
        return bytes([n])
    if n < 256:
        return bytes([0x81, n])
    return bytes([0x82, n >> 8, n & 255])


def tlv(tag, content):
    return bytes([tag]) + length_octets(len(content)) + content


ALG = {65: bytes.fromhex("300b0609608648016503040312"), 87: bytes.fromhex("300b0609608648016503040313")}
SIGLEN = {65: 3309, 87: 4627}


def independent(der):
    """The span offsets by a separate reading (not B's): outer SEQUENCE, first TLV, algorithm, BIT STRING."""
    def hdr(at):
        n = der[at + 1]
        if n < 128:
            return at + 2, n
        k = n & 127
        return at + 2 + k, int.from_bytes(der[at + 2 : at + 2 + k], "big")
    s, n = hdr(0)
    t0 = s
    cs, cn = hdr(t0)
    t1 = cs + cn
    a_s, a_n = hdr(t1)
    alg_bytes = der[t1 : a_s + a_n]
    alg = {v: k for k, v in ALG.items()}.get(alg_bytes)
    b_s, b_n = hdr(a_s + a_n)
    return t0, t1, alg, b_s + 1


def main():
    issuer_key = {"root": "root", "int": "root", "leaf": "int", "boot": "int", "csr": "leaf", "o-root": "root", "o-int": "root", "o-leaf": "int", "o-csr": "leaf"}
    tmp = tempfile.mkdtemp(prefix="rattle-pki-spans-")
    # Public keys from the fixture seeds (as in tests/offline_chain.py).
    for role, alg in (("root", "ML-DSA-87"), ("int", "ML-DSA-87"), ("leaf", "ML-DSA-65")):
        seed = hashlib.shake_256(("rattle-pki fixture " + role).encode()).hexdigest(32)
        k = os.path.join(tmp, role + ".key")
        subprocess.run(["openssl", "genpkey", "-algorithm", alg, "-pkeyopt", "hexseed:" + seed, "-out", k], check=True, capture_output=True)
        subprocess.run(["openssl", "pkey", "-in", k, "-pubout", "-out", os.path.join(tmp, role + ".pub")], check=True, capture_output=True)
    for name, signer in issuer_key.items():
        der = open(os.path.join(DATA, name + ".der"), "rb").read()
        got = split(der)
        check(got == independent(der), "%s: split equals the independent reading %s" % (name, got))
        if got is None:
            continue
        a, b, alg, c = got
        check(len(der) - c == SIGLEN[alg], "%s: the signature is exactly %d octets" % (name, SIGLEN[alg]))
        open(os.path.join(tmp, "span"), "wb").write(der[a:b])
        open(os.path.join(tmp, "sig"), "wb").write(der[c:])
        v = subprocess.run(["openssl", "pkeyutl", "-verify", "-rawin", "-pubin", "-inkey", os.path.join(tmp, signer + ".pub"), "-in", os.path.join(tmp, "span"), "-sigfile", os.path.join(tmp, "sig")], capture_output=True)
        check(v.returncode == 0, "%s: OpenSSL verifies the signature over exactly B's span" % name)
        # One octet more or fewer than the span is not what was signed.
        open(os.path.join(tmp, "span"), "wb").write(der[a : b + 1])
        v = subprocess.run(["openssl", "pkeyutl", "-verify", "-rawin", "-pubin", "-inkey", os.path.join(tmp, signer + ".pub"), "-in", os.path.join(tmp, "span"), "-sigfile", os.path.join(tmp, "sig")], capture_output=True)
        check(v.returncode != 0, "%s: the span plus one octet does not verify" % name)

    leaf = open(os.path.join(DATA, "leaf.der"), "rb").read()
    a, b, alg, c = split(leaf)
    tbs, sig = leaf[a:b], leaf[c:]

    def env(t, alg_der, bits_content):
        return tlv(0x30, t + alg_der + tlv(0x03, bits_content))

    check(split(env(tbs, ALG[87], b"\x00" + sig)) == (a, b, 87, c), "re-assembled envelope splits the same")
    check(split(leaf + b"\x00") is None, "refused: a trailing octet")
    check(split(leaf[:-1]) is None, "refused: one octet short")
    check(split(env(tbs, ALG[87], b"\x01" + sig)) is None, "refused: unused-bits octet 1")
    check(split(env(tbs, bytes.fromhex("300d06096086480165030403130500"), b"\x00" + sig)) is None, "refused: parameters present (05 00) in the outer AlgorithmIdentifier (RFC 9881)")
    check(split(env(tbs, ALG[87], b"\x00" + sig[:-1])) is None, "refused: a 4,626-octet ML-DSA-87 signature")
    check(split(env(tbs, ALG[65], b"\x00" + sig)) is None, "refused: an ML-DSA-65 identifier with a 4,627-octet signature")
    body = tbs + ALG[87] + tlv(0x03, b"\x00" + sig)
    check(split(b"\x30\x83\x00" + len(body).to_bytes(2, "big") + body) is None, "refused: a non-minimal three-octet length")
    check(split(b"\x30\x80" + body + b"\x00\x00") is None, "refused: the indefinite length")
    check(split(env(tlv(0x31, tbs[4:]), ALG[87], b"\x00" + sig)) is None, "refused: a first element that is not a SEQUENCE")
    # The 8,192-octet cap: an envelope of exactly 8,192 octets splits, one of 8,193 does not.
    def sized(total):
        # outer header 4, first TLV 4 + n, algorithm 13, BIT STRING 4 + 1 + 4,627: n + 4,653
        return env(tlv(0x30, b"\x00" * (total - 4653)), ALG[87], b"\x00" + sig)
    e8192, e8193 = sized(8192), sized(8193)
    check(len(e8192) == 8192 and split(e8192) is not None, "accepted: an envelope of exactly 8,192 octets")
    check(len(e8193) == 8193 and split(e8193) is None, "refused: an envelope of 8,193 octets")
    print("%d failure(s)" % len(failures))
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
