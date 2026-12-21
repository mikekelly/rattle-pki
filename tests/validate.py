"""Path validation through I1 (docs/PLAN.md §5.3, §7 M3, §8.5) on the proved driver's
`validate ROOT LEAF INT NAME NOW`: `validate_server` with the anchor taken from the root
certificate, the chain [leaf, intermediate], the expected name and the time. It answers `valid`
or the refusal's kind. The chains are B's (made through I1, testdata/chain2) and OpenSSL's own
(testdata/chain1/o-*), and changes of either made here; changed certificates are re-signed with
OpenSSL from the public fixture seeds where a refusal must not be masked by a bad signature.

Run: python3 -I tests/validate.py. Exits 0 only if every check passes.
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
DATA = os.path.join(ROOT, "testdata")
T0 = calendar.timegm((2026, 12, 20, 12, 0, 0))
failures = []


def check(cond, what):
    print(("ok   " if cond else "FAIL ") + what)
    if not cond:
        failures.append(what)


def validate(root, leaf, inter, name="example.test", now=T0):
    line = "validate %s %s %s %s %d\n" % (root.hex(), leaf.hex(), inter.hex(), name, now)
    p = subprocess.run([DRIVER], input=line.encode(), capture_output=True)
    return p.stdout.decode().strip()


def load(path):
    return open(os.path.join(DATA, path + ".der"), "rb").read()


def length_octets(n):
    return bytes([n]) if n < 128 else bytes([0x81, n]) if n < 256 else bytes([0x82, n >> 8, n & 255])


def tlv(tag, c):
    return bytes([tag]) + length_octets(len(c)) + c


def read(d, at):
    n = d[at + 1]
    if n < 128:
        return d[at], at + 2, at + 2 + n
    k = n & 127
    return d[at], at + 2 + k, at + 2 + k + int.from_bytes(d[at + 2 : at + 2 + k], "big")


def elements(d):
    out, at = [], 0
    while at < len(d):
        _, _, e = read(d, at)
        out.append(d[at:e])
        at = e
    return out


def contents(t):
    _, s, e = read(t, 0)
    return t[s:e]


class Cert:
    def __init__(self, der):
        tbs, self.alg, self.bits = elements(contents(der))
        (self.version, self.serial, self.sigalg, self.issuer, self.validity, self.subject, self.spki, self.exts) = elements(contents(tbs))
        self.ext_list = elements(contents(contents(self.exts)))

    def tbs(self, **kw):
        g = lambda k: kw.get(k, getattr(self, k))
        exts = tlv(0xA3, tlv(0x30, b"".join(kw.get("ext_list", self.ext_list))))
        return tlv(0x30, g("version") + g("serial") + g("sigalg") + g("issuer") + g("validity") + g("subject") + g("spki") + exts)


class Signer:
    """OpenSSL ML-DSA signing with a fixture key (FixtureEntropy's first draw for `name`)."""

    def __init__(self, d, name, alg):
        self.d = d
        self.key = os.path.join(d, name + ".key")
        seed = hashlib.shake_256(("rattle-pki fixture " + name).encode() + bytes(8)).hexdigest(32)
        subprocess.run(["openssl", "genpkey", "-algorithm", alg, "-pkeyopt", "hexseed:" + seed, "-out", self.key], check=True, capture_output=True)

    def cert(self, tbs, alg=bytes.fromhex("300b0609608648016503040313")):
        m, s = os.path.join(self.d, "m"), os.path.join(self.d, "s")
        open(m, "wb").write(tbs)
        subprocess.run(["openssl", "pkeyutl", "-sign", "-rawin", "-inkey", self.key, "-in", m, "-out", s, "-pkeyopt", "deterministic:1"], check=True, capture_output=True)
        return tlv(0x30, tbs + alg + tlv(3, b"\x00" + open(s, "rb").read()))


def ext(oid, value, critical=False):
    return tlv(0x30, tlv(6, oid) + (b"\x01\x01\xff" if critical else b"") + tlv(4, value))


def main():
    d = tempfile.mkdtemp(prefix="rattle-pki-validate-")
    root, inter, leaf, boot = load("chain2/root"), load("chain2/int"), load("chain2/leaf"), load("chain2/boot")
    nb, na = T0 - 60, T0 + 86400
    check(validate(root, leaf, inter) == "valid", "B's chain (through I1): valid for example.test")
    check(validate(root, boot, inter, "cat.test") == "valid", "B's bootstrap leaf: valid for cat.test")
    check(validate(root, leaf, inter, now=nb) == "valid" and validate(root, leaf, inter, now=na) == "valid", "both validity endpoints, inclusive (RFC 5280)")
    check(validate(root, leaf, inter, now=na + 1) == "expired", "notAfter + 1: expired")
    check(validate(root, leaf, inter, now=nb - 1) == "expired", "notBefore - 1: expired")
    check(validate(root, leaf, inter, "other.test") == "wrongname", "another name: wrongname")
    check(validate(root, leaf, inter, "test") == "wrongname" or validate(root, leaf, inter, "test").startswith("invalid"), "a suffix of the name: refused")
    check(validate(root, leaf, inter, "example.tes") == "wrongname", "a prefix of the name: wrongname")
    # Both SAN directions with canonical names (B-R3 finding 8): the SAN a proper suffix of the
    # expected name, label-aligned or not, and the expected name a proper suffix of the SAN (a
    # leaf for www.example.test, made by the driver in its own process); the SAN a proper prefix
    # of the expected name, and the expected name a label-aligned prefix of the SAN.
    check(validate(root, leaf, inter, "www.example.test") == "wrongname", "the SAN example.test, a canonical suffix of www.example.test: wrongname")
    check(validate(root, leaf, inter, "xample.test") == "wrongname", "xample.test, a canonical suffix of the SAN example.test not on a label boundary: wrongname")
    check(validate(root, leaf, inter, "example.test.example") == "wrongname", "the SAN example.test, a canonical prefix of example.test.example: wrongname")
    p = subprocess.run([DRIVER], input=("chain %d 0123456789abcdef www.example.test\n" % T0).encode(), capture_output=True)
    w = [bytes.fromhex(x) for x in p.stdout.decode().split()]
    check(p.returncode == 0 and len(w) == 5, "driver chain for www.example.test: five objects")
    if len(w) == 5:
        w_root, w_int, w_leaf = w[0], w[1], w[3]
        check(validate(w_root, w_leaf, w_int, "www.example.test") == "valid", "the www.example.test leaf: valid for www.example.test")
        check(validate(w_root, w_leaf, w_int, "example.test") == "wrongname", "example.test, a canonical suffix of the SAN www.example.test: wrongname")
        check(validate(w_root, w_leaf, w_int, "w.example.test") == "wrongname", "w.example.test, a canonical suffix of the SAN not on a label boundary: wrongname")
        check(validate(w_root, w_leaf, w_int, "www.example") == "wrongname", "www.example, a canonical prefix of the SAN www.example.test: wrongname")
        check(validate(w_root, w_leaf, w_int, "Www.Example.Test") == "wrongname", "the expected name is not folded (it must be canonical): wrongname")
    check(validate(root, boot, inter, "example.test") == "wrongname", "the bootstrap leaf for example.test: wrongname")
    o_root, o_int, o_leaf = load("chain1/o-root"), load("chain1/o-int"), load("chain1/o-leaf")
    # OpenSSL's own chain (OpenSSL-signed, OpenSSL-encoded): the programme's milestone check.
    check(validate(o_root, o_leaf, o_int) == "valid", "OpenSSL-generated conforming chain: valid (B's validate_server)")
    check(validate(root, o_leaf, o_int) == "badsignature", "OpenSSL's chain under B's root (same names, other key): badsignature at e0")
    p = subprocess.run([DRIVER], input=("chain %d fedcba9876543210 example.test\n" % T0).encode(), capture_output=True)
    other_root = bytes.fromhex(p.stdout.decode().split()[0])
    check(validate(other_root, leaf, inter) == "wronganchor", "B's chain under a root with another name: wronganchor")
    check(validate(root, leaf, inter + b"\x00") == "malformed", "a trailing octet on the intermediate: malformed")
    check(validate(root, leaf, root) in ("algorithm", "extensions", "caconstraints", "linkage"), "the root presented as the intermediate: refused (%s)" % validate(root, leaf, root))
    # Signatures (part B).
    bad = bytearray(leaf)
    bad[-1] ^= 1
    check(validate(root, bytes(bad), inter) == "badsignature", "a leaf signature octet changed: badsignature")
    bad = bytearray(inter)
    bad[-1] ^= 1
    check(validate(root, leaf, bytes(bad)) == "badsignature", "an intermediate signature octet changed: badsignature")
    # Structural refusals of properly signed certificates (part A), re-signed by the fixture intermediate key.
    isign = Signer(d, "int", "ML-DSA-87")
    c = Cert(leaf)
    check(validate(root, isign.cert(c.tbs()), inter) == "valid", "the leaf re-signed by the intermediate key: valid (sanity)")
    san_i = [i for i, e in enumerate(c.ext_list) if contents(e).startswith(tlv(6, bytes.fromhex("551d11")))][0]
    two = ext(bytes.fromhex("551d11"), tlv(0x30, tlv(0x82, b"example.test") + tlv(0x82, b"www.example.test")), True)
    check(validate(root, isign.cert(c.tbs(ext_list=c.ext_list[:san_i] + [two] + c.ext_list[san_i + 1 :])), inter) == "extensions", "a SAN with two dNSNames: extensions")
    nc = ext(bytes.fromhex("551d11"), tlv(0x30, tlv(0x82, b"example.test")), False)
    check(validate(root, isign.cert(c.tbs(ext_list=c.ext_list[:san_i] + [nc] + c.ext_list[san_i + 1 :])), inter) == "extensions", "a SAN not critical: extensions")
    mixed = ext(bytes.fromhex("551d11"), tlv(0x30, tlv(0x82, b"Example.TEST")), True)
    check(validate(root, isign.cert(c.tbs(ext_list=c.ext_list[:san_i] + [mixed] + c.ext_list[san_i + 1 :])), inter) == "valid", "a mixed-case SAN: valid (RFC 9525 §6)")
    check(validate(root, isign.cert(c.tbs(ext_list=list(reversed(c.ext_list)))), inter) == "valid", "the leaf's extensions reordered: valid (set semantics)")
    eku_i = [i for i, e in enumerate(c.ext_list) if contents(e).startswith(tlv(6, bytes.fromhex("551d25")))][0]
    eku2 = ext(bytes.fromhex("551d25"), tlv(0x30, tlv(6, bytes.fromhex("2b06010505070302")) + tlv(6, bytes.fromhex("2b06010505070301"))))
    check(validate(root, isign.cert(c.tbs(ext_list=c.ext_list[:eku_i] + [eku2] + c.ext_list[eku_i + 1 :])), inter) == "valid", "an EKU with clientAuth and serverAuth: valid")
    eku_c = ext(bytes.fromhex("551d25"), tlv(0x30, tlv(6, bytes.fromhex("2b06010505070302"))))
    check(validate(root, isign.cert(c.tbs(ext_list=c.ext_list[:eku_i] + [eku_c] + c.ext_list[eku_i + 1 :])), inter) == "extensions", "an EKU without serverAuth: extensions")
    bc_i = [i for i, e in enumerate(c.ext_list) if contents(e).startswith(tlv(6, bytes.fromhex("551d13")))][0]
    bc_ca = ext(bytes.fromhex("551d13"), tlv(0x30, b"\x01\x01\xff"), True)
    check(validate(root, isign.cert(c.tbs(ext_list=c.ext_list[:bc_i] + [bc_ca] + c.ext_list[bc_i + 1 :])), inter) == "caconstraints", "a leaf with cA TRUE: caconstraints")
    aki_i = [i for i, e in enumerate(c.ext_list) if contents(e).startswith(tlv(6, bytes.fromhex("551d23")))][0]
    aki = ext(bytes.fromhex("551d23"), tlv(0x30, tlv(0x80, b"\x11" * 20)))
    check(validate(root, isign.cert(c.tbs(ext_list=c.ext_list[:aki_i] + [aki] + c.ext_list[aki_i + 1 :])), inter) == "linkage", "AKI not the intermediate's SKI (names equal): linkage")
    check(validate(root, isign.cert(c.tbs(ext_list=c.ext_list + [ext(bytes.fromhex("551d0e"), tlv(4, b"\x22" * 20))])), inter) == "extensions", "a leaf with an SKI (outside the leaf's set): extensions")
    check(validate(root, isign.cert(c.tbs(subject=tlv(0x30, tlv(0x31, tlv(0x30, tlv(6, bytes.fromhex("550403")) + tlv(0x0C, b"example.test")))))), inter) == "linkage", "a non-empty leaf subject: linkage")
    other_issuer = tlv(0x30, tlv(0x31, tlv(0x30, tlv(6, bytes.fromhex("550403")) + tlv(0x0C, b"someone else"))))
    check(validate(root, isign.cert(c.tbs(issuer=other_issuer)), inter) == "linkage", "the leaf's issuer not the intermediate's subject: linkage")
    check(validate(root, isign.cert(c.tbs(spki=Cert(boot).spki)), inter, "example.test") == "valid", "the leaf with another ML-DSA-65 key: valid (the key is the CSR's business)")
    check(validate(root, isign.cert(c.tbs(), alg=bytes.fromhex("300b0609608648016503040312")), inter) == "algorithm", "outer algorithm 65 with an 87 TBS (RFC 5280 §4.1.1.2): algorithm")
    check(validate(root, isign.cert(c.tbs(sigalg=bytes.fromhex("300b0609608648016503040311")), alg=bytes.fromhex("300b0609608648016503040311")), inter) == "algorithm", "an id-ml-dsa-44 signature algorithm (well formed, unsupported): algorithm")
    check(validate(root, isign.cert(c.tbs(sigalg=bytes.fromhex("300d06096086480165030403130500")), alg=bytes.fromhex("300d06096086480165030403130500")), inter) == "algorithm", "ML-DSA-87 with parameters present (RFC 9881): algorithm")
    # A second intermediate under another root with the same names: the anchor signature fails.
    rsign = Signer(d, "root", "ML-DSA-87")
    ci = Cert(inter)
    check(validate(root, leaf, rsign.cert(ci.tbs())) == "valid", "the intermediate re-signed by the root key: valid (sanity)")
    other_root = Signer(d, "boot", "ML-DSA-87")
    check(validate(root, leaf, other_root.cert(ci.tbs())) == "badsignature", "the intermediate signed by another key with the same names: badsignature (e0)")
    # OpenSSL's own defaults (the Wave 0 recipe of PROFILE.md "Worst-case sizes"): random 20-octet
    # serials, SHA-1 key identifiers, OpenSSL's extension order. With its default leaf SKI the leaf
    # is outside the leaf's set; with the leaf SKI suppressed the chain must validate.
    for leaf_ski, expect in (("hash", "extensions"), ("none", "valid")):
        w = os.path.join(d, "w0-" + leaf_ski)
        os.makedirs(w)
        for role, alg in (("root", "ML-DSA-87"), ("int", "ML-DSA-87"), ("leaf", "ML-DSA-65")):
            subprocess.run(["openssl", "genpkey", "-algorithm", alg, "-out", os.path.join(w, role + ".key")], check=True, capture_output=True)
            subprocess.run(["openssl", "pkey", "-in", os.path.join(w, role + ".key"), "-pubout", "-out", os.path.join(w, role + ".pub")], check=True, capture_output=True)
        cnf = os.path.join(w, "x.cnf")
        open(cnf, "w").write("[root]\nbasicConstraints=critical,CA:TRUE,pathlen:1\nkeyUsage=critical,keyCertSign,cRLSign\nsubjectKeyIdentifier=hash\n"
                             "[int]\nbasicConstraints=critical,CA:TRUE,pathlen:0\nkeyUsage=critical,keyCertSign,cRLSign\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid:always\n"
                             "[leaf]\nbasicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=critical,DNS:example.test\nsubjectKeyIdentifier=%s\nauthorityKeyIdentifier=keyid:always\n" % leaf_ski)
        nbt = "261220115900Z"
        nat = "261221120000Z"
        run = lambda *a: subprocess.run(["openssl"] + list(a), check=True, capture_output=True)
        run("x509", "-new", "-subj", "/CN=rattle-cat test root 0123456789abcdef", "-key", os.path.join(w, "root.key"), "-not_before", nbt, "-not_after", nat, "-extfile", cnf, "-extensions", "root", "-out", os.path.join(w, "root.pem"))
        run("x509", "-new", "-subj", "/CN=rattle-cat test intermediate 0123456789abcdef", "-force_pubkey", os.path.join(w, "int.pub"), "-CA", os.path.join(w, "root.pem"), "-CAkey", os.path.join(w, "root.key"), "-not_before", nbt, "-not_after", nat, "-extfile", cnf, "-extensions", "int", "-out", os.path.join(w, "int.pem"))
        run("x509", "-new", "-subj", "/", "-force_pubkey", os.path.join(w, "leaf.pub"), "-CA", os.path.join(w, "int.pem"), "-CAkey", os.path.join(w, "int.key"), "-not_before", nbt, "-not_after", nat, "-extfile", cnf, "-extensions", "leaf", "-out", os.path.join(w, "leaf.pem"))
        der = {r: run("x509", "-in", os.path.join(w, r + ".pem"), "-outform", "DER").stdout for r in ("root", "int", "leaf")}
        ok = subprocess.run(["openssl", "verify", "-x509_strict", "-no-CApath", "-no-CAstore", "-CAfile", os.path.join(w, "root.pem"), "-untrusted", os.path.join(w, "int.pem"), "-attime", str(T0), os.path.join(w, "leaf.pem")], capture_output=True).returncode == 0
        serial_len = len(contents(Cert(der["leaf"]).serial))
        check(ok and validate(der["root"], der["leaf"], der["int"]) == expect, "OpenSSL default chain (leaf SKI %s, %d-octet serials), OpenSSL verify ok: B says %s" % (leaf_ski, serial_len, expect))
    def chain_of(*certs, name="example.test"):
        line = "validatechain %s %s %d %s\n" % (root.hex(), name, T0, " ".join(x.hex() for x in certs))
        return subprocess.run([DRIVER], input=line.encode(), capture_output=True).stdout.decode().strip()

    check(chain_of(leaf, inter) == "valid", "validatechain [leaf, intermediate]: valid")
    check(chain_of(leaf, inter, root) == "chainshape", "a three-certificate chain [leaf, intermediate, root]: chainshape")
    check(chain_of(leaf) == "chainshape", "a one-certificate chain: chainshape")
    unknown_crit = ext(bytes.fromhex("551d20"), tlv(0x30, b""), True)
    check(validate(root, isign.cert(c.tbs(ext_list=c.ext_list + [unknown_crit])), inter) == "extensions", "an unknown critical extension (certificatePolicies) on a properly signed leaf: extensions")
    nine = tlv(0x30, b"".join(tlv(6, bytes.fromhex("2b060105050703") + bytes([n])) for n in (1, 2, 3, 4, 5, 6, 8, 9, 10)))
    check(validate(root, isign.cert(c.tbs(ext_list=c.ext_list[:eku_i] + [ext(bytes.fromhex("551d25"), nine)] + c.ext_list[eku_i + 1 :])), inter) == "valid", "an EKU with nine purposes including serverAuth: valid (RFC 5280: no upper bound)")
    # The W0-D2-1 framing at the log's capacity (LOG_LIMIT = 256), observed through the driver.
    def at_fill(n, l=leaf):
        line = "validatelog %d %s %s %s example.test %d\n" % (n, root.hex(), l.hex(), inter.hex(), T0)
        return subprocess.run([DRIVER], input=line.encode(), capture_output=True).stdout.decode().strip()

    check(at_fill(0) == "valid 00002", "an empty log: valid, two entries appended")
    check(at_fill(254) == "valid 00256", "254 entries before: valid, the log exactly full")
    check(at_fill(255) == "logfull 00256", "255 entries before: e0 appended, then LogFull (one slot left)")
    check(at_fill(256) == "logfull 00256", "256 entries before: LogFull, nothing appended")
    bad = bytearray(leaf)
    bad[-1] ^= 1
    check(at_fill(254, bytes(bad)) == "badsignature 00256", "254 before, bad leaf signature: BadSignature with e0 and e1 appended")
    # Per-certificate validity: the intermediate's window ends before the leaf's.
    ci2 = Cert(inter)
    vb2, va2 = elements(contents(ci2.validity))
    short_int = rsign.cert(ci2.tbs(validity=tlv(0x30, vb2 + tlv(0x17, b"261220130000Z"))))
    check(validate(root, leaf, short_int, now=T0) == "valid", "an intermediate valid until 13:00: valid at 12:00")
    check(validate(root, leaf, short_int, now=T0 + 3601) == "expired", "the same at 13:00:01 (leaf still valid): expired")
    ip_san = ext(bytes.fromhex("551d11"), tlv(0x30, tlv(0x82, b"example.test") + tlv(0x87, bytes([127, 0, 0, 1]))), True)
    check(validate(root, isign.cert(c.tbs(ext_list=c.ext_list[:san_i] + [ip_san] + c.ext_list[san_i + 1 :])), inter) in ("extensions", "malformed"), "a SAN with an iPAddress beside the dNSName: refused (%s)" % validate(root, isign.cert(c.tbs(ext_list=c.ext_list[:san_i] + [ip_san] + c.ext_list[san_i + 1 :])), inter))
    # check_enrolled on the validated peer (I2): the exact DER and key.
    leaf_key = contents(elements(contents(Cert(leaf).spki))[1])[1:]
    boot_key = contents(elements(contents(Cert(boot).spki))[1])[1:]

    def enrolled(l, der, key):
        line = "enrolled %s %s %s example.test %d %s %s\n" % (root.hex(), l.hex(), inter.hex(), T0, der.hex(), key.hex())
        return subprocess.run([DRIVER], input=line.encode(), capture_output=True).stdout.decode().strip()

    check(enrolled(leaf, leaf, leaf_key) == "enrolled", "check_enrolled: the downloaded DER and the generated key: enrolled")
    resigned = isign.cert(c.tbs())
    check(enrolled(resigned, leaf, leaf_key) == "notenrolled", "check_enrolled: another DER with the same key (re-signed): notenrolled")
    check(enrolled(leaf, leaf, boot_key) == "notenrolled", "check_enrolled: the right DER, another key: notenrolled")
    check(enrolled(bytes(bad), leaf, leaf_key) == "refused", "check_enrolled is reached only after validation succeeds")
    # The validated peer's fields, against values computed here.
    line = "peer %s %s %s example.test %d\n" % (root.hex(), leaf.hex(), inter.hex(), T0)
    out = subprocess.run([DRIVER], input=line.encode(), capture_output=True).stdout.decode().split()
    root_spki = elements(contents(elements(contents(root))[0]))[6]
    check(out[:3] == ["entries", "00000", "00001"], "peer: entries (0, 1) in a fresh log")
    check(out[3:6] == ["validity", "%016x" % (T0 - 60), "%016x" % (T0 + 86400)], "peer: the leaf's validity [t0 - 60, t0 + 86400]")
    check(out[6:8] == ["identity", "example.test"], "peer: identity is the expected name")
    check(out[8:10] == ["anchor", hashlib.sha384(root_spki).hexdigest()], "peer: anchor is SHA-384 of the root's SPKI (hashlib)")
    check(out[10:12] == ["spki", root_spki.hex()], "anchor: spki() is the root's SPKI TLV")
    check(out[12:14] == ["leaf", leaf.hex()], "peer: leaf_der() is the leaf given")
    check(out[14:16] == ["int", inter.hex()], "peer: intermediate_der() is the intermediate given")
    check(out[16:18] == ["key", leaf_key.hex()] and len(out) == 18, "peer: leaf_public() is the leaf certificate's key")
    # The validation refusal kinds, exactly, for the root as intermediate and the IP SAN.
    check(validate(root, leaf, root) == "extensions", "the root presented as the intermediate: extensions (three extensions, not four)")
    check(validate(root, isign.cert(c.tbs(ext_list=c.ext_list[:san_i] + [ip_san] + c.ext_list[san_i + 1 :])), inter) == "extensions", "a SAN with an iPAddress: extensions")
    # e0 failing at capacity: BadSignature with e0 appended.
    bad_i = bytearray(inter)
    bad_i[-1] ^= 1
    line = "validatelog 200 %s %s %s example.test %d\n" % (root.hex(), leaf.hex(), bytes(bad_i).hex(), T0)
    check(subprocess.run([DRIVER], input=line.encode(), capture_output=True).stdout.decode().strip() == "badsignature 00201", "200 before, bad intermediate signature: BadSignature at e0, only e0 appended")
    # The shape-based precedence of path_check (README; Decode.antt `refused_kind`, B-R4 finding 8):
    # a certificate the decoder refuses is Algorithm or Extensions from its shape alone, so a
    # second fault that would be Malformed on its own is not reported.
    ml44 = bytes.fromhex("300b0609608648016503040311")
    no_exts = lambda **kw: tlv(0x30, b"".join(kw.get(k, getattr(c, k)) for k in ("version", "serial", "sigalg", "issuer", "validity", "subject", "spki")))
    bad_serial = tlv(2, b"\x00\x02")
    check(validate(root, isign.cert(c.tbs(serial=bad_serial)), inter) == "malformed", "mixed faults, control: a serial with a redundant leading 00 alone: malformed")
    check(validate(root, isign.cert(c.tbs(serial=bad_serial, sigalg=ml44), alg=ml44), inter) == "algorithm", "mixed faults: id-ml-dsa-44 and a non-minimal serial: algorithm (the serial is not reached)")
    junk87 = tlv(0x30, bytes.fromhex("0609608648016503040313") + b"\xff")
    check(validate(root, isign.cert(c.tbs(sigalg=junk87), alg=junk87), inter) == "algorithm", "mixed faults: ML-DSA-87 OID followed by a non-DER octet inside the AlgorithmIdentifier: algorithm (parameters unread)")
    gen_after = tlv(0x30, elements(contents(c.validity))[0] + tlv(0x18, b"20500101000000Z"))
    check(validate(root, isign.cert(no_exts(validity=gen_after)), inter) == "extensions", "mixed faults: no extensions field and a GeneralizedTime notAfter: extensions (validity not reached)")
    spki_parts = elements(contents(c.spki))
    bad_bits = tlv(0x30, spki_parts[0] + tlv(3, b"\x01" + contents(spki_parts[1])[1:]))
    check(validate(root, isign.cert(no_exts(spki=bad_bits)), inter) == "extensions", "mixed faults: no extensions field and a key BIT STRING with unused bits 1: extensions")
    check(validate(root, isign.cert(c.tbs(spki=bad_bits)), inter) == "malformed", "mixed faults, control: the key BIT STRING with unused bits 1 alone: malformed")
    print("%d failure(s)" % len(failures))
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
