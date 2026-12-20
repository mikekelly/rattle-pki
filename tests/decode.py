"""The exact certificate decoder (docs/PLAN.md §4.3; `pki_decode::decode_cert`, two-sided against
the twin `spec/specs/Decode.antt`) on the proved driver's `decode`: B's and OpenSSL's
certificates are accepted, and each field-level departure from the profile's grammar is
refused, including ones that re-encoding alone would not catch (Astra B-R1 finding 2). The
signature is not checked here (that is `validate_server`'s), so changed TBSs keep their old one.

Run: python3 -I tests/decode.py. Exits 0 only if every check passes.
"""

import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
DRIVER = os.path.join(ROOT, "bazel-bin", "cli", "pkicli")
failures = []


def check(cond, what):
    print(("ok   " if cond else "FAIL ") + what)
    if not cond:
        failures.append(what)


def decode(der):
    p = subprocess.run([DRIVER], input=("decode %s\n" % der.hex()).encode(), capture_output=True)
    return p.stdout.decode().strip()


def length_octets(n):
    return bytes([n]) if n < 128 else bytes([0x81, n]) if n < 256 else bytes([0x82, n >> 8, n & 255])


def tlv(tag, c):
    return bytes([tag]) + length_octets(len(c)) + c


def read(d, at):
    """(tag, contents start, contents end) at `at` (test-side reader)."""
    n = d[at + 1]
    if n < 128:
        return d[at], at + 2, at + 2 + n
    k = n & 127
    ln = int.from_bytes(d[at + 2 : at + 2 + k], "big")
    return d[at], at + 2 + k, at + 2 + k + ln


def elements(d):
    out, at = [], 0
    while at < len(d):
        t, s, e = read(d, at)
        out.append(d[at:e])
        at = e
    return out


def contents(t):
    _, s, e = read(t, 0)
    return t[s:e]


class Cert:
    def __init__(self, der):
        _, s, e = read(der, 0)
        tbs, alg, bits = elements(der[s:e])
        self.alg, self.bits = alg, bits
        f = elements(contents(tbs))
        self.version, self.serial, self.sigalg, self.issuer, self.validity, self.subject, self.spki, self.exts = f
        self.ext_list = elements(contents(contents(self.exts)))

    def der(self, **kw):
        g = lambda k: kw.get(k, getattr(self, k))
        exts = kw.get("exts_field") or tlv(0xA3, tlv(0x30, b"".join(kw.get("ext_list", self.ext_list))))
        tbs = tlv(0x30, g("version") + g("serial") + g("sigalg") + g("issuer") + g("validity") + g("subject") + g("spki") + exts)
        return tlv(0x30, tbs + g("alg") + g("bits"))


def ext(oid, value, critical=None):
    return tlv(0x30, tlv(6, oid) + ({True: b"\x01\x01\xff", False: b"\x01\x01\x00"}.get(critical, b"")) + tlv(4, value))


OID_EKU, OID_SKI = bytes.fromhex("551d25"), bytes.fromhex("551d0e")


def main():
    data = os.path.join(ROOT, "testdata")
    for f in ("chain1/root", "chain1/int", "chain1/leaf", "chain1/boot", "chain1/o-root", "chain1/o-int", "chain1/o-leaf", "chain2/root", "chain2/int", "chain2/leaf", "chain2/boot"):
        check(decode(open(os.path.join(data, f + ".der"), "rb").read()) == "valid 00087 00087", "accepted: " + f)
    c = Cert(open(os.path.join(data, "chain2", "leaf.der"), "rb").read())
    check(decode(c.der()) == "valid 00087 00087", "the test-side rebuild of the leaf is accepted (sanity)")
    # Field canonicality beyond re-encoding.
    check(decode(c.der(serial=tlv(2, b"\x00\x02"))) == "invalid", "serial with a redundant leading 00: refused")
    check(decode(c.der(serial=tlv(2, b"\x80"))) == "invalid", "negative serial: refused")
    check(decode(c.der(serial=tlv(2, b"\x00"))) == "invalid", "serial 0: refused")
    check(decode(c.der(serial=tlv(2, b"\x01" * 20))) == "valid 00087 00087", "a 20-octet serial: accepted (RFC 5280 §4.1.2.2)")
    check(decode(c.der(serial=tlv(2, b"\x01" * 21))) == "invalid", "a 21-octet serial: refused")
    eku = [e for e in c.ext_list if contents(e).startswith(tlv(6, OID_EKU))][0]
    i = c.ext_list.index(eku)
    eku_value = contents(elements(contents(eku))[1])
    explicit_false = c.ext_list[:i] + [ext(OID_EKU, eku_value, critical=False)] + c.ext_list[i + 1 :]
    check(decode(c.der(ext_list=explicit_false)) == "invalid", "explicit critical FALSE (DEFAULT written): refused")
    check(decode(c.der(ext_list=c.ext_list + [eku])) == "invalid", "a duplicate extension: refused")
    unknown = ext(bytes.fromhex("551d20"), tlv(0x30, b""))
    check(decode(c.der(ext_list=c.ext_list + [unknown])) == "invalid", "an unknown non-critical extension (certificatePolicies): refused")
    check(decode(c.der(ext_list=c.ext_list + [ext(bytes.fromhex("551d20"), tlv(0x30, b""), critical=True)])) == "invalid", "an unknown critical extension: refused")
    check(decode(c.der(ext_list=list(reversed(c.ext_list)))) == "valid 00087 00087", "the leaf's extensions in another order: accepted by the decoder (sets are the path check's)")
    eku2 = ext(OID_EKU, tlv(0x30, tlv(6, bytes.fromhex("2b06010505070301")) + tlv(6, bytes.fromhex("2b06010505070302"))))
    check(decode(c.der(ext_list=c.ext_list[:i] + [eku2] + c.ext_list[i + 1 :])) == "valid 00087 00087", "an EKU with serverAuth and clientAuth: accepted")
    bad_oid = ext(OID_EKU, tlv(0x30, tlv(6, bytes.fromhex("2b0601050507800301"))))
    check(decode(c.der(ext_list=c.ext_list[:i] + [bad_oid] + c.ext_list[i + 1 :])) == "invalid", "an EKU OID with a non-minimal component (0x80): refused")
    ku = [e for e in c.ext_list if contents(e).startswith(tlv(6, bytes.fromhex("551d0f")))][0]
    j = c.ext_list.index(ku)
    ku_bad = ext(bytes.fromhex("551d0f"), tlv(3, b"\x06\x80"), critical=True)
    check(decode(c.der(ext_list=c.ext_list[:j] + [ku_bad] + c.ext_list[j + 1 :])) == "invalid", "keyUsage with a wrong unused-bit count (6 for digitalSignature): refused")
    # Keys and algorithms.
    spki = contents(c.spki)
    alg, bits = elements(spki)
    check(decode(c.der(spki=tlv(0x30, alg + tlv(3, contents(bits)[:-1])))) == "invalid", "a 1,951-octet ML-DSA-65 key: refused")
    check(decode(c.der(spki=tlv(0x30, alg + tlv(3, b"\x01" + contents(bits)[1:])))) == "invalid", "the key's BIT STRING with unused bits: refused")
    check(decode(c.der(spki=tlv(0x30, bytes.fromhex("300d06096086480165030403120500") + bits))) == "invalid", "SPKI algorithm with parameters present (RFC 9881): refused")
    check(decode(c.der(sigalg=bytes.fromhex("300d06096086480165030403130500"))) == "invalid", "TBS signature algorithm with parameters present: refused")
    check(decode(c.der(sigalg=bytes.fromhex("300b0609608648016503040312"))) == "invalid", "TBS signature algorithm 65, outer 87: refused")
    # Names and times.
    check(decode(c.der(subject=tlv(0x30, tlv(0x31, tlv(0x30, tlv(6, bytes.fromhex("550403")) + tlv(0x13, b"x")))))) == "invalid", "a PrintableString CN (not the profile's UTF8String): refused")
    check(decode(c.der(subject=tlv(0x30, tlv(0x31, tlv(0x30, tlv(6, bytes.fromhex("550403")) + tlv(0x0C, b"x" * 65)))))) == "invalid", "a 65-octet CN: refused (D-X4)")
    vb, va = elements(contents(c.validity))
    check(decode(c.der(validity=tlv(0x30, tlv(0x17, b"691231235959Z") + va))) == "invalid", "notBefore in 1969: refused (D-X3)")
    check(decode(c.der(validity=tlv(0x30, tlv(0x18, b"20261220115900Z") + va))) == "invalid", "a GeneralizedTime before 2050: refused")
    check(decode(c.der(validity=tlv(0x30, tlv(0x17, b"2612201159Z") + va))) == "invalid", "UTCTime without seconds: refused")
    check(decode(c.der(validity=tlv(0x30, tlv(0x17, b"261320115900Z") + va))) == "invalid", "month 13: refused")
    # The version.
    check(decode(c.der(version=bytes.fromhex("a003020101"))) == "invalid", "version v2: refused")
    # OpenSSL's default-style leaf (with SKI): the decoder accepts it; the path check refuses the set.
    ski = ext(OID_SKI, tlv(4, b"\x11" * 20))
    check(decode(c.der(ext_list=c.ext_list + [ski])) == "valid 00087 00087", "a leaf with an SKI: accepted by the decoder")
    print("%d failure(s)" % len(failures))
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
