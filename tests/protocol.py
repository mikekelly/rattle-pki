"""The driver protocol (rattle-http CONVENTIONS.md "Proved drivers"): one request per line, one
answer line each; hex in either case, lower case out; a malformed request stops the driver with
exit status 2 after the answers before it; an input that is not UTF-8 gives status 1.

Run: python3 -I tests/protocol.py. Exits 0 only if every check passes.
"""

import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
DRIVER = os.path.join(os.path.dirname(HERE), "bazel-bin", "cli", "pkicli")
failures = []


def check(cond, what):
    print(("ok   " if cond else "FAIL ") + what)
    if not cond:
        failures.append(what)


def run(data):
    p = subprocess.run([DRIVER], input=data, capture_output=True)
    return p.returncode, p.stdout.decode(errors="replace").split("\n")


def main():
    code, out = run(b"utc 0\nutc 2524607999\n")
    check(code == 0 and out[:2] == ["3730303130313030303030305a", "3439313233313233353935395a"], "utc: 1970 and the last second of 2049")
    code, out = run(b"utc 2524608000\n")
    check(code == 0 and out[0] == "invalid", "utc: 2050 is invalid (no call)")
    code, out = run(b"parseutc 3730303130313030303030305A\n")
    check(code == 0 and out[0] == "0000000000000000", "hex in upper case is accepted")
    code, out = run(b"\nutc 0\n")
    check(code == 0 and out[0] == "3730303130313030303030305a", "an empty line is skipped")
    code, out = run(b"utc 0\nbogus 1\nutc 0\n")
    check(code == 2 and out[0] == "3730303130313030303030305a" and out[1] == "", "an unknown request: status 2 after the earlier answers")
    code, _ = run(b"utc  0\n")
    check(code == 2, "two spaces: malformed, status 2")
    code, _ = run(b"split 0g\n")
    check(code == 2, "a non-hex digit: malformed, status 2")
    code, _ = run(b"split abc\n")
    check(code == 2, "an odd number of hex digits: malformed, status 2")
    code, _ = run(b"utc 12345678901234567890\n")
    check(code == 2, "a 20-digit number: malformed, status 2")
    code, _ = run(b"rootname 0123456789ABCDEF\n")
    check(code == 2, "a run-id in upper case: malformed, status 2")
    code, _ = run(b"utc 0\n\xff\xfe\n")
    check(code == 1, "input that is not UTF-8: status 1")
    code, out = run(b"canonical example.test\ncanonical EXAMPLE.test\nfromwire EXAMPLE.test\n")
    check(code == 0 and out[:3] == ["valid", "invalid", "example.test"], "canonical and fromwire")
    # One IssuerIds per process: a second `chain` in the same process cannot take the issuer ids.
    code, out = run(b"chain 1797768000 0123456789abcdef example.test\nchain 1797768000 0123456789abcdef example.test\n")
    check(code == 0 and len(out[0].split()) == 5 and out[1] == "invalid", "IssuerIds::take succeeds once per process: the second chain is invalid")
    print("%d failure(s)" % len(failures))
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
