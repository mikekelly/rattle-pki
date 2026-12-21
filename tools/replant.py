#!/usr/bin/env python3
"""tools/replant.py COPY [NAME-PREFIX ...]: re-runs the planted bugs of docs/PROOFS.md.

Every plant is a list of exact text replacements in one file, applied by tools/plant.sh, which
runs that crate's trial (`tools/b run TARGET.dev`), restores the file and classifies the answer
(caught-by-proof, caught-by-checker, NOT-CAUGHT, INCONCLUSIVE). Run it against a disposable copy,
never against a checkout that another build reads (rattle-http CONVENTIONS.md, "Planting bugs"):

    git clone -q . ../rattle-pki-plant && cp user.bazelrc ../rattle-pki-plant/
    RATTLE_CPUS=<cpus> python3 -I tools/replant.py ../rattle-pki-plant [NAME-PREFIX ...]

The copy must sit beside this checkout (MODULE.bazel names ../rattle/rattle) and carry the same
user.bazelrc (its disk cache). Each record (the exact diff and the trial's diagnostic) is written
to THIS checkout's docs/plants/, and one line per plant is printed: the verdict, MISMATCH when it
differs from the expected one, the name, the file and the first refusal line. With prefixes, only
the plants whose names start with one of them run.

PLANTS lists, in order: the plants of the roadmap round (the round trip over the producers, the
exported serial bound, and name-stable versions of the five B-R4 plants that were inconclusive),
then CATALOGUE: every earlier row of docs/PROOFS.md as exact replacements against the code of
this revision (the session-1 prose rows, and the B-R4 records' diffs).
"""
import os
import pathlib
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent

# A planted no-op `verify_tbs` beside validate_server: it records nothing and answers true (the
# signature check skipped). Being called `verify_tbs`, the call keeps its step name
# (`verify_tbs-ok0`/`-ok1`), so the trial reaches the framing proof instead of failing on a
# missing fact name (the reason the B-R4 versions were inconclusive).
SKIPPED = """/// Planted: the signature check skipped. Nothing is recorded and the answer is true.
mod skipped {
    use rattle_http_shared::keys::{Public87, Sig87};
    use rattle_http_shared::sig::CryptoLog;

    pub fn verify_tbs(log: &mut CryptoLog, _pk: &Public87, _tbs: &[u8], _sig: &Sig87) -> bool
        ensures id { log.new.id ≡ log.old.id }
        ensures room { length log.old.entries < 256 → log.new.entries ≡ log.old.entries }
    {
        true
    }
}

/// Whether `n` is the empty Name."""

RT = "validate/lemmas/RoundTrip.antt"

ROUND = [
    # ── The five B-R4 plants that were inconclusive, name-stable ─────────────────────────────
    {"name": "R5 Mandatory B (name-stable, shadowed): the anchor signature's verdict ignored",
     "row": "B-R4 inconclusive 'anchor signature's verdict ignored': e0 recorded, `let ok0 = ok0 || true;` before the test",
     "file": "validate/src/lib.rt", "target": "//validate:pki_validate",
     "edits": [("    if !ok0 {\n", "    let ok0 = ok0 || true;\n    if !ok0 {\n")], "expect": "caught-by-proof"},
    {"name": "R5 Mandatory B (name-stable): the anchor signature check skipped (no-op verify_tbs)",
     "row": "B-R4 inconclusive 'the intermediate's signature under the anchor key skipped': e0 neither made nor recorded, the answer true",
     "file": "validate/src/lib.rt", "target": "//validate:pki_validate",
     "edits": [("    let ok0 = sig::verify_tbs(log, &anchor.key,", "    let ok0 = skipped::verify_tbs(log, &anchor.key,"),
               ("/// Whether `n` is the empty Name.", SKIPPED)], "expect": "caught-by-proof"},
    {"name": "R5 Mandatory crypto consumer (name-stable, shadowed): the leaf's verdict ignored",
     "row": "B-R4 inconclusive 'validate_server accepts without the leaf's ok entry' (name-stable): e1 recorded, `let ok1 = ok1 || true;`",
     "file": "validate/src/lib.rt", "target": "//validate:pki_validate",
     "edits": [("    if !ok1 {\n", "    let ok1 = ok1 || true;\n    if !ok1 {\n")], "expect": "caught-by-proof"},
    {"name": "R5 Mandatory crypto consumer (name-stable): true in place of the leaf's check",
     "row": "B-R4 inconclusive 'validate_server accepts without the leaf's ok entry': e1 replaced by a no-op that records nothing and answers true",
     "file": "validate/src/lib.rt", "target": "//validate:pki_validate",
     "edits": [("    let ok1 = sig::verify_tbs(log, &ik,", "    let ok1 = skipped::verify_tbs(log, &ik,"),
               ("/// Whether `n` is the empty Name.", SKIPPED)], "expect": "caught-by-proof"},
    {"name": "R5 check_enrolled ignores the peer's key (name-stable: the expected key read twice)",
     "row": "B-R4 inconclusive 'check_enrolled ignores the key': k is the expected key, so the key comparison always holds",
     "file": "validate/src/lib.rt", "target": "//validate:pki_validate",
     "edits": [("    let k = p.leaf_public.to_bytes();", "    let k = expected_public.to_bytes();")], "expect": "caught-by-proof"},
    {"name": "R5 S1 (name-stable): the unused-bits test reads the signature's last octet (span sig_at)",
     "row": "Session-1 'signature accepted with a non-zero unused-bits octet', name-stable: `der[s]` read as `der[e - 1]`, so a non-zero unused-bits octet passes whenever the signature's last octet is 0 (the plain removal of the test only breaks the hand proof's fact names)",
     "file": "span/src/lib.rt", "target": "//span:pki_span",
     "edits": [("            if der[s] != 0u8 {", "            if der[e - 1usize] != 0u8 {")], "expect": "caught-by-proof"},
    {"name": "R5 B-R3 (name-stable): prepare_intermediate records its own key as issuer key",
     "row": "B-R3 round 'prepare_intermediate records its own key as issuer key', name-stable: the root's key is still read, then `up` is shadowed by a copy of the intermediate's own key (the plain replacement only removes the `public` fact a hand proof cites)",
     "file": "x509/src/issue.rt", "target": "//x509:pki_x509",
     "edits": [("    up.extend_from_slice(root.public());\n    Ok(PreparedCertificate { tbs: tbs, issuer: issuer, serial: value, subject_public: public, role: 1u8, issuer_public: up })",
                "    up.extend_from_slice(root.public());\n    let up: Vec<u8> = public.clone();\n    Ok(PreparedCertificate { tbs: tbs, issuer: issuer, serial: value, subject_public: public, role: 1u8, issuer_public: up })")],
     "expect": "caught-by-proof"},
    {"name": "R5 S1 (name-stable): trailing octets after the outer SEQUENCE accepted (n shadowed by e)",
     "row": "Session-1 'trailing octets after the outer SEQUENCE accepted', name-stable: `let n: usize = e;` before the test, so the outer TLV need not end the input (the plain removal only removes the goal and fact a hand proof names)",
     "file": "span/src/lib.rt", "target": "//span:pki_span",
     "edits": [("            if e != n {\n                return None;\n            }\n            match first_at(der, s) {",
                "            let n: usize = e;\n            if e != n {\n                return None;\n            }\n            match first_at(der, s) {")],
     "expect": "caught-by-proof"},
    # ── The round trip over the producers (validate/lemmas/RoundTrip.antt) ──────────────────
    {"name": "R5 round trip: issued-chain without the premise that the root info names the root",
     "row": "roadmap: `ri.1 ≡ root_name run` (root_info's ensures) replaced by a vacuous premise; the intermediate's issuer then need not be the anchor's subject",
     "file": RT, "target": "//validate:pki_validate",
     "edits": [("    → ri.1 ≡ root_name run\n    → wf_tbs (int_of ri runi si ni ik) ≡ true → length (encode_tbs (int_of ri runi si ni ik)) ≤ 3543\n    → length ti ≡ 4627 → length runi ≡ 16\n    → ii.1 ≡ int_name runi → ii.2 ≡ ski ik → length ii.2 ≡ 20\n    → wf_tbs (leaf_of ii sl nl lk dns) ≡ true → length (encode_tbs (leaf_of ii sl nl lk dns)) ≤ 3543\n    → length tl ≡ 4627 → canonical dns ≡ true\n    → max (ni - 60) ri.3 ≤ t → t ≤ min (ni + 86400) ri.4 → nl - 60 ≤ t → t ≤ min (nl + 86400) ii.4\n    → (a ≡ (root_name run, rk, spki 87 rk))\n      × (check a",
                "    → ri.1 ≡ ri.1\n    → wf_tbs (int_of ri runi si ni ik) ≡ true → length (encode_tbs (int_of ri runi si ni ik)) ≤ 3543\n    → length ti ≡ 4627 → length runi ≡ 16\n    → ii.1 ≡ int_name runi → ii.2 ≡ ski ik → length ii.2 ≡ 20\n    → wf_tbs (leaf_of ii sl nl lk dns) ≡ true → length (encode_tbs (leaf_of ii sl nl lk dns)) ≤ 3543\n    → length tl ≡ 4627 → canonical dns ≡ true\n    → max (ni - 60) ri.3 ≤ t → t ≤ min (ni + 86400) ri.4 → nl - 60 ≤ t → t ≤ min (nl + 86400) ii.4\n    → (a ≡ (root_name run, rk, spki 87 rk))\n      × (check a")],
     "expect": "caught-by-proof"},
    {"name": "R5 round trip: issued-chain claims e1 under the root key",
     "row": "roadmap: the leaf's Verify entry stated under the root key rk instead of the intermediate's key ik",
     "file": RT, "target": "//validate:pki_validate",
     "edits": [("            ≡ verify_of ik (leaf_of ii sl nl lk dns) tl b)\nissued-chain run", "            ≡ verify_of rk (leaf_of ii sl nl lk dns) tl b)\nissued-chain run")],
     "expect": "caught-by-proof"},
    {"name": "R5 round trip: round-trip-producers admits the leaf's notAfter + 1",
     "row": "roadmap: the time premise `t ≤ min (nl + 86400) ii.4` widened by one second in round-trip-producers",
     "file": RT, "target": "//validate:pki_validate",
     "edits": [("t ≤ min (nl + 86400) ii.4\n    → (length [", "t ≤ min (nl + 86400) ii.4 + 1\n    → (length [")],
     "expect": "caught-by-proof"},
    # ── assemble's key binding (pki/src/lib.rt `bound`) ─────────────────────────────────────
    {"name": "R5 assemble bound: issue_by_root without the key comparison and its claim",
     "row": "roadmap: issue_by_root checks only the role, and its prove! of the binding is gone, so assemble is called on a preparation whose recorded issuer key need not be the signing key",
     "file": "pki/src/lib.rt", "target": "//pki:pki_api",
     "edits": [("    if p.role() > 1u8 || !same_bytes(p.issuer_public(), &kp) {\n        return Err(IssueRefusal::Binding);\n    }\n    prove! { (p.5 ≡ k.now) × ((p.4 ≡ 0) ⊎ (p.4 ≡ 1)) };",
                "    if p.role() > 1u8 {\n        return Err(IssueRefusal::Binding);\n    }")],
     "expect": "caught-by-proof"},
    # ── The exported serial bound (x509/src/issue.rt `serial8`) ─────────────────────────────
    {"name": "R5 serial8: SerialAlloc's range widened to 2^64",
     "row": "roadmap: the token's invariant no longer carries the counter's 2^63 stop, so the preparers cannot export 1 ≤ serial < 2^63 and ≤ 8 octets",
     "file": "x509/src/issue.rt", "target": "//x509:pki_x509",
     "edits": [("    ghost range: { (1 ≤ value) × (value < 2 ^ 63) },", "    ghost range: { (1 ≤ value) × (value < 2 ^ 64) },")],
     "expect": "caught-by-proof"},
    {"name": "R5 serial8: prepare_intermediate claims 7 octets",
     "row": "roadmap: the exported bound stated as 7 octets for the intermediate (false from 2^55)",
     "file": "x509/src/issue.rt", "target": "//x509:pki_x509",
     "edits": [("(length (der.int_pos p.2) ≤ 8)\n    }\n    ensures ok_when {\n        (p : List ℕ × ℕ × ℕ × List ℕ × ℕ × List ℕ) → result ≡ Ok p →\n        (serial.0 ≡ root.now.0)",
                "(length (der.int_pos p.2) ≤ 7)\n    }\n    ensures ok_when {\n        (p : List ℕ × ℕ × ℕ × List ℕ × ℕ × List ℕ) → result ≡ Ok p →\n        (serial.0 ≡ root.now.0)")],
     "expect": "caught-by-proof"},
]

# ── Every earlier row of docs/PROOFS.md ─────────────────────────────────────────────────
# Rattle-pki planted bugs as exact replacements against the current source (branch `roadmap`),
# for a runner that applies each entry's edits in order to `file` (every OLD occurs exactly once
# at its turn, as tools/plant.sh requires), runs the trial of `target` (`tools/b run TARGET.dev`)
# and restores the file. One entry per bug of docs/PROOFS.md.
#
# Part A re-creates the prose rows of docs/PROOFS.md (every table except "B-R4: reproducible
# records"); a row naming several bugs separated by ";" gives one entry each. The session-1
# table is four blank-line-separated blocks (lines 25-48, 50-63, 65-70, 72-79 of
# docs/PROOFS.md), called "Session-1 block 1".."block 4" below. Rows with an exact record in
# docs/plants/ are not repeated in A: part B covers them (see the list at the end).
#
# Part B converts the "## Exact diff" of every docs/plants/*.txt record (made at 4f8c976 or
# 1b15d58) into OLD/NEW edits against the current files, except the control and the five
# INCONCLUSIVE records (listed in the trailing comment).
#
# expect: "caught-by-proof" (a proof, KAT or hand answer refuses the build), "caught-by-checker"
# (the compiler's linearity check), "NOT-CAUGHT" (none in this catalogue).

CATALOGUE = [
    # ── Part A: prose rows ──────────────────────────────────────────────────────────────────

    # Session-1 block 1 (docs/PROOFS.md lines 25-48)
    {
        "name": "S1: signature accepted with a non-zero unused-bits octet (span sig_at)",
        "row": "Session-1 block 1: signature accepted with a non-zero unused-bits octet (span/src/lib.rt); the unused-bits test in sig_at removed",
        "file": "span/src/lib.rt",
        "target": "//span:pki_span",
        "edits": [
            ("            if der[s] != 0u8 {\n                return None;\n            }\n",
             ""),
        ],
        "expect": "caught-by-proof",
    },
    {
        "name": "S1: trailing octets after the outer SEQUENCE accepted (span split_core)",
        "row": "Session-1 block 1: trailing octets after the outer SEQUENCE accepted (span/src/lib.rt); the e != n test in split_core removed",
        "file": "span/src/lib.rt",
        "target": "//span:pki_span",
        "edits": [
            ("            if e != n {\n                return None;\n            }\n            match first_at(der, s) {",
             "            match first_at(der, s) {"),
        ],
        "expect": "caught-by-proof",
    },
    {
        "name": "S1: wrong high-tag test, 30 for 31 (der tlv_span)",
        "row": "Session-1 block 1: wrong high-tag test (30 for 31) (der/src/lib.rt)",
        "file": "der/src/lib.rt",
        "target": "//der:pki_der",
        "edits": [
            ("    if t % 32u8 == 31u8 {",
             "    if t % 32u8 == 30u8 {"),
        ],
        "expect": "caught-by-proof",
    },
    {
        "name": "S1: 0x83 length read as 0x82 (der read_len_at)",
        "row": "Session-1 block 1: 0x83 read as 0x82 (der/src/lib.rt reader); the 0x82 branch also taken for 0x83",
        "file": "der/src/lib.rt",
        "target": "//der:pki_der",
        "edits": [
            ("    if b == 130u8 {",
             "    if b == 130u8 || b == 131u8 {"),
        ],
        "expect": "caught-by-proof",
    },
    {
        "name": "S1: x == 1 for x == 0 on a 0x82 length (der read_len_at)",
        "row": "Session-1 block 1: `x == 1` for `x == 0` on 0x82 (der/src/lib.rt reader)",
        "file": "der/src/lib.rt",
        "target": "//der:pki_der",
        "edits": [
            ("        if x == 0u8 {",
             "        if x == 1u8 {"),
        ],
        "expect": "caught-by-proof",
    },
    {
        "name": "S1: contents filling the buffer refused (der tlv_span)",
        "row": "Session-1 block 1: contents filling the buffer refused (der/src/lib.rt reader); `len > n - s` made `>=`",
        "file": "der/src/lib.rt",
        "target": "//der:pki_der",
        "edits": [
            ("            if len > n - s {",
             "            if len >= n - s {"),
        ],
        "expect": "caught-by-proof",
    },
    {
        "name": "S1: pad octet pushed as 1 (der push_int_pos)",
        "row": "Session-1 block 1: pad octet pushed as 1 (der/src/lib.rt writer, push_int_pos)",
        "file": "der/src/lib.rt",
        "target": "//der:pki_der",
        "edits": [
            ("        c.push(0u8);",
             "        c.push(1u8);"),
        ],
        "expect": "caught-by-proof",
    },
    {
        "name": "S1: n < 255 in push_len (der writer)",
        "row": "Session-1 block 1: `n < 255` in `push_len` (der/src/lib.rt writer)",
        "file": "der/src/lib.rt",
        "target": "//der:pki_der",
        "edits": [
            ("    } else if n < 256usize {",
             "    } else if n < 255usize {"),
        ],
        "expect": "caught-by-proof",
    },
    {
        "name": "S1: day + 1 in civil (time)",
        "row": "Session-1 block 1: day + 1 in `civil` (time/src/lib.rt)",
        "file": "time/src/lib.rt",
        "target": "//time:pki_time",
        "edits": [
            ("    let d = doy.saturating_sub((153 * mp + 2) / 5) + 1;",
             "    let d = doy.saturating_sub((153 * mp + 2) / 5) + 2;"),
        ],
        "expect": "caught-by-proof",
    },
    {
        "name": "S1: a false month bound (time civil ensures small)",
        "row": "Session-1 block 1: a false month bound (time/src/lib.rt). Ambiguous; read literally as a false claimed bound: civil's `ensures small` says month < 12 (December is 12). Alternative reading: fields_ok's `m <= 12` loosened",
        "file": "time/src/lib.rt",
        "target": "//time:pki_time",
        "edits": [
            ("    ensures small { result.1 < 100 × result.2 < 100 }",
             "    ensures small { result.1 < 12 × result.2 < 100 }"),
        ],
        "expect": "caught-by-proof",
    },
    {
        "name": "S1: Some(t + 1) in parse_utc (time)",
        "row": "Session-1 block 1: `Some(t + 1)` (time/src/lib.rt parse_utc)",
        "file": "time/src/lib.rt",
        "target": "//time:pki_time",
        "edits": [
            ("            return Some(t);",
             "            return Some(t + 1);"),
        ],
        "expect": "caught-by-proof",
    },
    {
        "name": "S1: field-range check dropped (time parse_utc)",
        "row": "Session-1 block 1: field-range check dropped (time/src/lib.rt); parse_utc's call of fields_ok removed",
        "file": "time/src/lib.rt",
        "target": "//time:pki_time",
        "edits": [
            ("    if !fields_ok(y, m, d, h, mi, s) {\n        return None;\n    }\n",
             ""),
        ],
        "expect": "caught-by-proof",
    },
    {
        "name": "S1: trailing - accepted (dns canonical)",
        "row": "Session-1 block 1: trailing `-` accepted (dns/src/lib.rt); canonical's ends-with-hyphen flag never set",
        "file": "dns/src/lib.rt",
        "target": "//dns:pki_dns",
        "edits": [
            ("                eh = 45 == c;",
             "                eh = false;"),
        ],
        "expect": "caught-by-proof",
    },
    {
        "name": "S1: xn-- accepted (dns canonical)",
        "row": "Session-1 block 1: `xn--` accepted (dns/src/lib.rt); canonical's xn-- flag never set",
        "file": "dns/src/lib.rt",
        "target": "//dns:pki_dns",
        "edits": [
            ("            p4 = 120 == c && p3;",
             "            p4 = false;"),
        ],
        "expect": "caught-by-proof",
    },
    {
        "name": "S1: 64 for 63 (dns label_ok)",
        "row": "Session-1 block 1: 64 for 63 (dns/src/lib.rt label_ok)",
        "file": "dns/src/lib.rt",
        "target": "//dns:pki_dns",
        "edits": [
            ("    1 <= n && n <= 63 && letters",
             "    1 <= n && n <= 64 && letters"),
        ],
        "expect": "caught-by-proof",
    },
    {
        "name": "S1: leading - read as trailing (dns canonical)",
        "row": "Session-1 block 1: leading `-` read as trailing (dns/src/lib.rt); the reverse scan's ends-with-hyphen flag updated at every octet, so it ends holding the label's first octet",
        "file": "dns/src/lib.rt",
        "target": "//dns:pki_dns",
        "edits": [
            ("            if n == 0 {\n                eh = 45 == c;\n            }",
             "            eh = 45 == c;"),
        ],
        "expect": "caught-by-proof",
    },
    {
        "name": "S1 twin: trailing - accepted (Dns.antt label_ok)",
        "row": "Session-1 block 1: the same three in the twin (dns/specs/Dns.antt), KATs; 'the same three' read as trailing -, xn-- and 64 for 63 (leading - read as trailing is the code's reverse scan, absent from the twin). This: trailing `-` accepted",
        "file": "dns/specs/Dns.antt",
        "target": "//dns:pki_dns",
        "edits": [
            ("    not (ends_hyphen l) && not (starts_with XN l)",
             "    not (starts_with XN l)"),
        ],
        "expect": "caught-by-proof",
    },
    {
        "name": "S1 twin: xn-- accepted (Dns.antt label_ok)",
        "row": "Session-1 block 1: the same three in the twin (dns/specs/Dns.antt), KATs; this: `xn--` accepted",
        "file": "dns/specs/Dns.antt",
        "target": "//dns:pki_dns",
        "edits": [
            ("    not (ends_hyphen l) && not (starts_with XN l)",
             "    not (ends_hyphen l)"),
        ],
        "expect": "caught-by-proof",
    },
    {
        "name": "S1 twin: 64 for 63 (Dns.antt label_ok)",
        "row": "Session-1 block 1: the same three in the twin (dns/specs/Dns.antt), KATs; this: 64 for 63",
        "file": "dns/specs/Dns.antt",
        "target": "//dns:pki_dns",
        "edits": [
            ("leb (length l) 63",
             "leb (length l) 64"),
        ],
        "expect": "caught-by-proof",
    },
    {
        "name": "S1: leaf extension order swapped, EKU before KU (x509 leaf_exts)",
        "row": "Session-1 block 1: leaf extension order swapped (EKU before KU) (x509/src/lib.rt leaf_exts)",
        "file": "x509/src/lib.rt",
        "target": "//x509:pki_x509",
        "edits": [
            ("    push_ext(&mut e, &ku_oid, true, &ku);\n    push_ext(&mut e, &eku_oid, false, &eku);",
             "    push_ext(&mut e, &eku_oid, false, &eku);\n    push_ext(&mut e, &ku_oid, true, &ku);"),
        ],
        "expect": "caught-by-proof",
    },
    {
        "name": "S1: root SKI over the wrong octets (x509 root_exts)",
        "row": "Session-1 block 1: root SKI over the wrong octets (x509/src/lib.rt root_exts); the SKI hashed over the basicConstraints value instead of the key",
        "file": "x509/src/lib.rt",
        "target": "//x509:pki_x509",
        "edits": [
            ("    let id: Vec<u8> = ski(key);\n    let mut sv: Vec<u8> = Vec::new();\n    pki_der::push_tlv(&mut sv, 4u8, &id);\n    let mut e: Vec<u8> = Vec::new();",
             "    let id: Vec<u8> = ski(&bc);\n    let mut sv: Vec<u8> = Vec::new();\n    pki_der::push_tlv(&mut sv, 4u8, &id);\n    let mut e: Vec<u8> = Vec::new();"),
        ],
        "expect": "caught-by-proof",
    },
    {
        "name": "S1: 2050 admission guard off by one second (x509 prepare_root)",
        "row": "Session-1 block 1: 2050 admission guard off by one second (x509/src/issue.rt prepare_root); `t0 >= 2524521600` made `>`",
        "file": "x509/src/issue.rt",
        "target": "//x509:pki_x509",
        "edits": [
            ("    let SerialAlloc { issuer, value } = serial;\n    if t0 < 60u64 || t0 >= 2524521600u64 {",
             "    let SerialAlloc { issuer, value } = serial;\n    if t0 < 60u64 || t0 > 2524521600u64 {"),
        ],
        "expect": "caught-by-proof",
    },
    {
        "name": "S1: serial counter not advanced (x509 take)",
        "row": "Session-1 block 1: serial counter not advanced (x509/src/issue.rt take)",
        "file": "x509/src/issue.rt",
        "target": "//x509:pki_x509",
        "edits": [
            ("        self.next = value + 1u64;",
             "        self.next = value;"),
        ],
        "expect": "caught-by-proof",
    },
    {
        "name": "S1: leaf prepared from another issuer's serial token (x509 prepare_leaf_tbs)",
        "row": "Session-1 block 1: leaf prepared from another issuer's serial token (x509/src/issue.rt prepare_leaf_tbs); the WrongIssuer test removed",
        "file": "x509/src/issue.rt",
        "target": "//x509:pki_x509",
        "edits": [
            ("    if owner != issuer.id() {\n        return Err(IssueError::WrongIssuer);\n    }\n",
             ""),
        ],
        "expect": "caught-by-proof",
    },
    {
        "name": "S1: leaf basicConstraints written as cA TRUE (x509 leaf_exts)",
        "row": "Session-1 block 1: leaf basicConstraints written as cA TRUE (x509/src/lib.rt leaf_exts)",
        "file": "x509/src/lib.rt",
        "target": "//x509:pki_x509",
        "edits": [
            ("    let bc: [u8; 2] = [48u8, 0u8];",
             "    let bc: [u8; 5] = [48u8, 3u8, 1u8, 1u8, 255u8];"),
        ],
        "expect": "caught-by-proof",
    },
    {
        "name": "S1: leaf notBefore now - 59 (x509 leaf_tbs)",
        "row": "Session-1 block 1: leaf notBefore `now − 59` (x509/src/lib.rt leaf_tbs)",
        "file": "x509/src/lib.rt",
        "target": "//x509:pki_x509",
        "edits": [
            ("    tbs_of(serial, int_name, now - 60u64, na, &empty, 65u8, key, &exts)",
             "    tbs_of(serial, int_name, now - 59u64, na, &empty, 65u8, key, &exts)"),
        ],
        "expect": "caught-by-proof",
    },
    {
        "name": "S1: the entry after the signing one cited, index + 1 (pki issue_by_root)",
        "row": "Session-1 block 1: the entry after the signing one cited (index + 1) (pki/src/lib.rt issue_by_root)",
        "file": "pki/src/lib.rt",
        "target": "//pki:pki_api",
        "edits": [
            ("    match sig::sign_tbs_root(log, k, p.tbs(), rnd) {\n        Ok(signature) => Ok(assemble(log, p, &signature, at, &k.public_key(), issuer)),",
             "    match sig::sign_tbs_root(log, k, p.tbs(), rnd) {\n        Ok(signature) => Ok(assemble(log, p, &signature, at + 1usize, &k.public_key(), issuer)),"),
        ],
        "expect": "caught-by-proof",
    },

    # Session-1 block 2 (docs/PROOFS.md lines 50-63)
    {
        "name": "S1: CSR name compared as a prefix (csr check_csr)",
        "row": "Session-1 block 2: name compared as a prefix (csr/src/lib.rt check_csr); the CSR's name compared as a prefix of the order's, as the SAN record does",
        "file": "csr/src/lib.rt",
        "target": "//csr:pki_csr",
        "edits": [
            ("                    if !same_bytes(&dns, order_name) {",
             "                    if !(dns.len() <= order_name.len() && same_bytes(&dns, &order_name[..dns.len()])) {"),
        ],
        "expect": "caught-by-proof",
    },
    {
        "name": "S1: prohibited key not refused (csr check_csr)",
        "row": "Session-1 block 2: prohibited key not refused (csr/src/lib.rt check_csr)",
        "file": "csr/src/lib.rt",
        "target": "//csr:pki_csr",
        "edits": [
            ("                    if any_same(&key, prohibited) {",
             "                    if false && any_same(&key, prohibited) {"),
        ],
        "expect": "caught-by-proof",
    },
    {
        "name": "S1: CRI span off by one, b + 1 (csr check_csr)",
        "row": "Session-1 block 2: CRI span off by one (`b + 1`) (csr/src/lib.rt check_csr); read as the returned CRI span (cri_end + 1), not the span decode_cri reads",
        "file": "csr/src/lib.rt",
        "target": "//csr:pki_csr",
        "edits": [
            ("                    Ok((a, b, a + 31usize, c))",
             "                    Ok((a, b + 1usize, a + 31usize, c))"),
        ],
        "expect": "caught-by-proof",
    },
    {
        "name": "S1: BadSignature reported as LogFull (csr verify_csr)",
        "row": "Session-1 block 2: `BadSignature` reported as `LogFull` (csr/src/lib.rt verify_csr)",
        "file": "csr/src/lib.rt",
        "target": "//csr:pki_csr",
        "edits": [
            ("                Err(CsrRefusal::BadSignature)",
             "                Err(CsrRefusal::LogFull)"),
        ],
        "expect": "caught-by-proof",
    },
    {
        "name": "S1: bootstrap_prepare returns a fresh ACME counter, serial 1 reused (x509)",
        "row": "Session-1 block 2: `bootstrap_prepare` returns a fresh ACME counter (serial 1 reused) (x509/src/issue.rt)",
        "file": "x509/src/issue.rt",
        "target": "//x509:pki_x509",
        "edits": [
            ("int_info: iinfo, int_counter: ic })",
             "int_info: iinfo, int_counter: issuer_counter(iid) })"),
        ],
        "expect": "caught-by-proof",
    },
    {
        "name": "S1: the bootstrap leaf's serial taken from the root's counter (x509)",
        "row": "Session-1 block 2: the bootstrap leaf's serial taken from the root's counter (x509/src/issue.rt bootstrap_prepare)",
        "file": "x509/src/issue.rt",
        "target": "//x509:pki_x509",
        "edits": [
            ("    let l1: SerialAlloc = match ic.take() {",
             "    let l1: SerialAlloc = match rc.take() {"),
        ],
        "expect": "caught-by-proof",
    },
    {
        "name": "S1: bootstrap validity bound off by one (x509 bootstrap_prepare)",
        "row": "Session-1 block 2: bootstrap validity bound off by one (x509/src/issue.rt); bootstrap_prepare's `t0 >= 2524521600` made `>` (the row does not say which bound; the 2050 one chosen)",
        "file": "x509/src/issue.rt",
        "target": "//x509:pki_x509",
        "edits": [
            ("{\n    if t0 < 60u64 || t0 >= 2524521600u64 {",
             "{\n    if t0 < 60u64 || t0 > 2524521600u64 {"),
        ],
        "expect": "caught-by-proof",
    },
    {
        "name": "S1: an extra root serial taken (x509 bootstrap_prepare)",
        "row": "Session-1 block 2: an extra root serial taken (the intermediate would get 3) (x509/src/issue.rt); the linearity checker: the extra SerialAlloc is never consumed",
        "file": "x509/src/issue.rt",
        "target": "//x509:pki_x509",
        "edits": [
            ("    let rinfo: IssuerInfo = root_info(rid, run, t0, root_key);\n",
             "    let rinfo: IssuerInfo = root_info(rid, run, t0, root_key);\n    let extra: SerialAlloc = match rc.take() {\n        None => return Err(IssueError::Ids),\n        Some(a) => a,\n    };\n"),
        ],
        "expect": "caught-by-checker",
    },
    {
        "name": "S1: root and intermediate serials swapped (x509 bootstrap_prepare)",
        "row": "Session-1 block 2: root and intermediate serials swapped (x509/src/issue.rt); both root serials taken first, the root prepared with s2 and the intermediate with s1, so the refusal paths drop a live SerialAlloc (the linearity checker)",
        "file": "x509/src/issue.rt",
        "target": "//x509:pki_x509",
        "edits": [
            ("    let s1: SerialAlloc = match rc.take() {\n        None => return Err(IssueError::Ids),\n        Some(a) => a,\n    };\n    let root: PreparedCertificate = match prepare_root(run, s1, t0, root_key) {",
             "    let s1: SerialAlloc = match rc.take() {\n        None => return Err(IssueError::Ids),\n        Some(a) => a,\n    };\n    let s2: SerialAlloc = match rc.take() {\n        None => return Err(IssueError::Ids),\n        Some(a) => a,\n    };\n    let root: PreparedCertificate = match prepare_root(run, s2, t0, root_key) {"),
            ("    let s2: SerialAlloc = match rc.take() {\n        None => return Err(IssueError::Ids),\n        Some(a) => a,\n    };\n    let intermediate: PreparedCertificate = match prepare_intermediate(&rinfo, run, s2, t0, int_key) {",
             "    let intermediate: PreparedCertificate = match prepare_intermediate(&rinfo, run, s1, t0, int_key) {"),
        ],
        "expect": "caught-by-checker",
    },
    {
        "name": "S1: prepare_leaf with a key other than the CSR's (pki leaf.rt)",
        "row": "Session-1 block 2: `prepare_leaf` with a key other than the CSR's (pki/src/leaf.rt); an all-zero key",
        "file": "pki/src/leaf.rt",
        "target": "//pki:pki_api",
        "edits": [
            ("    let key: [u8; 1952] = key_array(csr.public());",
             "    let key: [u8; 1952] = [0u8; 1952];"),
        ],
        "expect": "caught-by-proof",
    },
    {
        "name": "S1: prepare_leaf with a fixed name instead of the CSR's (pki leaf.rt)",
        "row": "Session-1 block 2: `prepare_leaf` with a fixed name instead of the CSR's (pki/src/leaf.rt); the fixed name cat.test",
        "file": "pki/src/leaf.rt",
        "target": "//pki:pki_api",
        "edits": [
            ("    pki_x509::issue::prepare_leaf_tbs(issuer, serial, now, &key, csr.name())",
             "    let fixed: [u8; 8] = [99u8, 97u8, 116u8, 46u8, 116u8, 101u8, 115u8, 116u8];\n    pki_x509::issue::prepare_leaf_tbs(issuer, serial, now, &key, &fixed)"),
        ],
        "expect": "caught-by-proof",
    },
    {
        "name": "S1: a wrong refl claim in the DNS agreement file (dns Shared.antt, control)",
        "row": "Session-1 block 2: a wrong `refl` claim in the DNS agreement file (dns/lemmas/Shared.antt), control; all_digits-agree's statement negated, so its `[] = refl` case claims true ≡ false",
        "file": "dns/lemmas/Shared.antt",
        "target": "//dns:pki_dns",
        "edits": [
            ("pub all_digits-agree : (l : List ℕ) → all_digits l ≡ sh.all sh.is_digit l",
             "pub all_digits-agree : (l : List ℕ) → all_digits l ≡ not (sh.all sh.is_digit l)"),
        ],
        "expect": "caught-by-proof",
    },

    # Session-1 block 3 (docs/PROOFS.md lines 65-70)
    {
        "name": "S1: redundant serial 00 accepted (decode serial_ok)",
        "row": "Session-1 block 3: redundant serial `00` accepted (decode/src/lib.rt serial_ok)",
        "file": "decode/src/lib.rt",
        "target": "//decode:pki_decode",
        "edits": [
            ("        s.len() - 2 <= 18 && s[0] < 128 && !(s[0] == 0 && s[1] < 128)",
             "        s.len() - 2 <= 18 && s[0] < 128"),
        ],
        "expect": "caught-by-proof",
    },
    {
        "name": "S1: explicit critical FALSE accepted (decode read_ext)",
        "row": "Session-1 block 3: explicit `critical FALSE` accepted (decode/src/lib.rt); read_ext skips `01 01 00` as it skips `01 01 ff`",
        "file": "decode/src/lib.rt",
        "target": "//decode:pki_decode",
        "edits": [
            ("            let v = if crit { read_tag(4, &rest[3..]) } else { read_tag(4, &rest) };",
             "            let v = if crit || (rest.len() >= 3 && rest[0] == 1 && rest[1] == 1 && rest[2] == 0) { read_tag(4, &rest[3..]) } else { read_tag(4, &rest) };"),
        ],
        "expect": "caught-by-proof",
    },
    {
        "name": "S1: duplicate extension accepted (decode exts_ok)",
        "row": "Session-1 block 3: duplicate extension accepted (decode/src/lib.rt exts_ok)",
        "file": "decode/src/lib.rt",
        "target": "//decode:pki_decode",
        "edits": [
            ("    ext_value_ok(&es[0].oid, &es[0].value) && !oid_in(&es[0].oid, &es[1..]) && exts_ok(&es[1..])",
             "    ext_value_ok(&es[0].oid, &es[0].value) && exts_ok(&es[1..])"),
        ],
        "expect": "caught-by-proof",
    },
    {
        "name": "S1: unknown OID accepted (decode ext_value_ok)",
        "row": "Session-1 block 3: unknown OID accepted (decode/src/lib.rt ext_value_ok)",
        "file": "decode/src/lib.rt",
        "target": "//decode:pki_decode",
        "edits": [
            ("        aki_ok(v)\n    } else {\n        false\n    }",
             "        aki_ok(v)\n    } else {\n        true\n    }"),
        ],
        "expect": "caught-by-proof",
    },
    {
        "name": "S1: 2,591-octet ML-DSA-87 key accepted (decode key_ok)",
        "row": "Session-1 block 3: 2,591-octet ML-DSA-87 key accepted (decode/src/lib.rt key_ok)",
        "file": "decode/src/lib.rt",
        "target": "//decode:pki_decode",
        "edits": [
            ("(a == 87 && k.len() == 2592)",
             "(a == 87 && (k.len() == 2592 || k.len() == 2591))"),
        ],
        "expect": "caught-by-proof",
    },
    {
        "name": "S1 twin: the OID end rule, the old wrong rule put back (spec Decode.antt)",
        "row": "Session-1 block 3: twin: the OID end rule (found by the decoder KATs, then fixed) (spec/specs/Decode.antt); re-creates the exact rule fixed by ac1b543, `oid_body_ok start [] = not start`",
        "file": "spec/specs/Decode.antt",
        "target": "//spec:pki_spec",
        "edits": [
            ("oid_body_ok start [] = start",
             "oid_body_ok start [] = not start"),
        ],
        "expect": "caught-by-proof",
    },

    # Session-1 block 4 (docs/PROOFS.md lines 72-79)
    {
        "name": "S1 Mandatory B twin: SAN compared as a prefix (Path.antt name_ok_for)",
        "row": "Session-1 block 4: Mandatory (B) SAN compared as a prefix, in the twin (spec/specs/Path.antt name_ok_for); the name as a prefix of `expected`, as the code record does (chain-ok's name-chain rewrite breaks in pki_spec; the code-vs-twin proof is //decode:pki_decode)",
        "file": "spec/specs/Path.antt",
        "target": "//spec:pki_spec",
        "edits": [
            ("    | Some d ↦ elim (from_wire d) [ None ↦ false | Some n ↦ same n expected ]",
             "    | Some d ↦ elim (from_wire d) [ None ↦ false | Some n ↦ leb (length n) (length expected) && same n (take (length n) expected) ]"),
        ],
        "expect": "caught-by-proof",
    },
    {
        "name": "S1: a full log after e0 reported as BadSignature, W0-D2-1 (validate code)",
        "row": "Session-1 block 4: a full log after e0 reported as `BadSignature` (W0-D2-1) (validate/src/lib.rt validate_server; the code plant, the twin one is a record)",
        "file": "validate/src/lib.rt",
        "target": "//validate:pki_validate",
        "edits": [
            ("    if log.len() >= LOG_LIMIT {\n        return Err(ValidationError::LogFull);",
             "    if log.len() >= LOG_LIMIT {\n        return Err(ValidationError::BadSignature);"),
        ],
        "expect": "caught-by-proof",
    },
    {
        "name": "S1 (W-time): the ok1 test flipped (validate_server)",
        "row": "Session-1 block 4: (W-time) the ok1 test flipped (validate/src/lib.rt validate_server)",
        "file": "validate/src/lib.rt",
        "target": "//validate:pki_validate",
        "edits": [
            ("    if !ok1 {",
             "    if ok1 {"),
        ],
        "expect": "caught-by-proof",
    },
    {
        "name": "S1 (W-time): the leaf's span verified at e0 (validate_server)",
        "row": "Session-1 block 4: (W-time) the leaf's span verified at e0 (validate/src/lib.rt validate_server); e0 over the leaf's TBS span instead of the intermediate's",
        "file": "validate/src/lib.rt",
        "target": "//validate:pki_validate",
        "edits": [
            ("    let ok0 = sig::verify_tbs(log, &anchor.key, &int_der[facts.int_tbs_start..facts.int_tbs_end], &s0);",
             "    let ok0 = sig::verify_tbs(log, &anchor.key, &leaf_der[facts.leaf_tbs_start..facts.leaf_tbs_end], &s0);"),
        ],
        "expect": "caught-by-proof",
    },

    # Re-plants after the conformance review (B-R2 finding 12)
    {
        "name": "B-R2 f12: the peer cites e1 as its e0 entry, (n + 1, n + 1)",
        "row": "Re-plants (B-R2 finding 12): `entries: (n, n + 1)` → `(n + 1, n + 1)` (validate/src/lib.rt)",
        "file": "validate/src/lib.rt",
        "target": "//validate:pki_validate",
        "edits": [
            ("        entries: (n, n + 1),",
             "        entries: (n + 1, n + 1),"),
        ],
        "expect": "caught-by-proof",
    },

    # Plants of the review round (B-R2)
    {
        "name": "B-R2: build_csr with the old length-only name check",
        "row": "B-R2 round: `build_csr` with the old length-only name check (pki/src/lib.rt); the check before 72b24a9, `dns.len() > 253`",
        "file": "pki/src/lib.rt",
        "target": "//pki:pki_api",
        "edits": [
            ("    if !pki_dns::canonical(dns) {",
             "    if dns.len() > 253 {"),
        ],
        "expect": "caught-by-proof",
    },
    {
        "name": "B-R2: build_csr refusing after a successful signature",
        "row": "B-R2 round: `build_csr` refusing after a successful signature (pki/src/lib.rt); Err(Name) in the Ok arm",
        "file": "pki/src/lib.rt",
        "target": "//pki:pki_api",
        "edits": [
            ("            Ok(pki_x509::encode_csr(cri.as_slice(), &bytes))",
             "            let _csr: Vec<u8> = pki_x509::encode_csr(cri.as_slice(), &bytes);\n            Err(BuildError::Name)"),
        ],
        "expect": "caught-by-proof",
    },
    {
        "name": "B-R2: issue_by_root reporting every signing error as LogFull",
        "row": "B-R2 round: `issue_by_root` reporting every signing error as `LogFull` (pki/src/lib.rt)",
        "file": "pki/src/lib.rt",
        "target": "//pki:pki_api",
        "edits": [
            ("    match sig::sign_tbs_root(log, k, p.tbs(), rnd) {\n        Ok(signature) => Ok(assemble(log, p, &signature, at, &k.public_key(), issuer)),\n        Err(e) => Err(IssueRefusal::Signing(e)),",
             "    match sig::sign_tbs_root(log, k, p.tbs(), rnd) {\n        Ok(signature) => Ok(assemble(log, p, &signature, at, &k.public_key(), issuer)),\n        Err(_e) => Err(IssueRefusal::Signing(SignError::LogFull)),"),
        ],
        "expect": "caught-by-proof",
    },
    {
        "name": "B-R2: prepare_root accepting any serial",
        "row": "B-R2 round: `prepare_root` accepting any serial (x509/src/issue.rt); the Serial refusal removed",
        "file": "x509/src/issue.rt",
        "target": "//x509:pki_x509",
        "edits": [
            ("    if value != 1u64 {\n        return Err(IssueError::Serial);\n    }\n",
             ""),
        ],
        "expect": "caught-by-proof",
    },
    {
        "name": "B-R2: prepare_leaf_tbs with a length-only name check",
        "row": "B-R2 round: `prepare_leaf_tbs` with a length-only name check (x509/src/issue.rt); canonical replaced by `dns.len() > 253`, as build_csr's old check",
        "file": "x509/src/issue.rt",
        "target": "//x509:pki_x509",
        "edits": [
            ("    if !pki_dns::canonical(dns) {",
             "    if dns.len() > 253usize {"),
        ],
        "expect": "caught-by-proof",
    },
    {
        "name": "B-R2: prepare_root not checking the run-id",
        "row": "B-R2 round: `prepare_root` not checking the run-id (x509/src/issue.rt)",
        "file": "x509/src/issue.rt",
        "target": "//x509:pki_x509",
        "edits": [
            ("    if !run_ok(run) {\n        return Err(IssueError::RunId);\n    }\n    if value != 1u64 {",
             "    if value != 1u64 {"),
        ],
        "expect": "caught-by-proof",
    },
    {
        "name": "B-R2: assemble storing a signature other than the one in the DER",
        "row": "B-R2 round: `assemble` storing a signature other than the one in the DER (pki/src/lib.rt); an all-zero 4,627-octet signature stored",
        "file": "pki/src/lib.rt",
        "target": "//pki:pki_api",
        "edits": [
            ("    signature.extend_from_slice(&bytes);",
             "    let zero: [u8; 4627] = [0u8; 4627];\n    signature.extend_from_slice(&zero);"),
        ],
        "expect": "caught-by-proof",
    },
    {
        "name": "B-R2 twin: the EKU bound of 8 put back (Decode.antt eku_ok)",
        "row": "B-R2 round: the EKU bound of 8 put back (twin spec/specs/Decode.antt eku_ok), caught by the KAT accepts-eku-9",
        "file": "spec/specs/Decode.antt",
        "target": "//spec:pki_spec",
        "edits": [
            ("        leb 1 (length os) && all_oids_ok os && same v (seq (tlvs 6 os))",
             "        leb 1 (length os) && leb (length os) 8 && all_oids_ok os && same v (seq (tlvs 6 os))"),
        ],
        "expect": "caught-by-proof",
    },
    {
        "name": "B-R2 twin: an empty issuer allowed (Decode.antt issuer_ok)",
        "row": "B-R2 round: an empty issuer allowed (twin spec/specs/Decode.antt issuer_ok)",
        "file": "spec/specs/Decode.antt",
        "target": "//spec:pki_spec",
        "edits": [
            ("issuer_ok n = not (same n NAME_EMPTY) && name_ok n",
             "issuer_ok n = name_ok n"),
        ],
        "expect": "caught-by-proof",
    },
    {
        "name": "B-R2 twin: an extension failure classified as Malformed (Path.antt decoded_check)",
        "row": "B-R2 round: an extension failure classified as `Malformed`, twin half (spec/specs/Path.antt decoded_check), caught by path_check-extensions",
        "file": "spec/specs/Path.antt",
        "target": "//spec:pki_spec",
        "edits": [
            ("    (cond (not (exts_ok l.exts && exts_ok i.exts)) (Some 3)",
             "    (cond (not (exts_ok l.exts && exts_ok i.exts)) (Some 1)"),
        ],
        "expect": "caught-by-proof",
    },
    {
        "name": "B-R2 code: an extension failure classified as Malformed (decode kinds)",
        "row": "B-R2 round: an extension failure classified as `Malformed`, code half (decode/src/lib.rt kinds)",
        "file": "decode/src/lib.rt",
        "target": "//decode:pki_decode",
        "edits": [
            ("    } else if !(exts_ok(&l.exts) && exts_ok(&i.exts)) {\n        Some(3)",
             "    } else if !(exts_ok(&l.exts) && exts_ok(&i.exts)) {\n        Some(1)"),
        ],
        "expect": "caught-by-proof",
    },
    {
        "name": "B-R2: an empty anchor subject accepted (validate anchor_from_root)",
        "row": "B-R2 round: an empty anchor subject accepted (validate/src/lib.rt anchor_from_root)",
        "file": "validate/src/lib.rt",
        "target": "//validate:pki_validate",
        "edits": [
            ("            if m.key_alg() == 87 && !empty_name(m.subject()) {",
             "            if m.key_alg() == 87 {"),
        ],
        "expect": "caught-by-proof",
    },

    # Twin plants (B-R3 finding 5): the four other rows have records (part B)
    {
        "name": "B-R3 f5 Mandatory B twin: the TBS contents lose their first octet in env_first",
        "row": "Twin plants (B-R3 finding 5): Mandatory (B) signed span off by one: the TBS contents lose their first octet in env_first (spec/specs/Envelope.antt)",
        "file": "spec/specs/Envelope.antt",
        "target": "//spec:pki_spec",
        "edits": [
            ("env_first (Some x) = cond (eqb x.0 48) (env_alg (tlv 48 x.1) (read_tlv x.2)) None",
             "env_first (Some x) = cond (eqb x.0 48) (env_alg (tlv 48 (drop 1 x.1)) (read_tlv x.2)) None"),
        ],
        "expect": "caught-by-proof",
    },

    # Plants of the B-R3 round
    {
        "name": "B-R3: issue_by_root no longer compares the issuer key",
        "row": "B-R3 round: `issue_by_root` no longer compares the issuer key (pki/src/lib.rt)",
        "file": "pki/src/lib.rt",
        "target": "//pki:pki_api",
        "edits": [
            ("    if p.role() > 1u8 || !same_bytes(p.issuer_public(), &kp) {",
             "    if p.role() > 1u8 {"),
        ],
        "expect": "caught-by-proof",
    },
    {
        "name": "B-R3: issue_by_intermediate accepts any role",
        "row": "B-R3 round: `issue_by_intermediate` accepts any role (pki/src/lib.rt)",
        "file": "pki/src/lib.rt",
        "target": "//pki:pki_api",
        "edits": [
            ("    if p.role() != 2u8 || !same_bytes(p.issuer_public(), &kp) {",
             "    if !same_bytes(p.issuer_public(), &kp) {"),
        ],
        "expect": "caught-by-proof",
    },
    {
        "name": "B-R3: prepare_intermediate records its own key as issuer key",
        "row": "B-R3 round: `prepare_intermediate` records its own key as issuer key (x509/src/issue.rt)",
        "file": "x509/src/issue.rt",
        "target": "//x509:pki_x509",
        "edits": [
            ("    up.extend_from_slice(root.public());",
             "    up.extend_from_slice(key);"),
        ],
        "expect": "caught-by-proof",
    },
    {
        "name": "B-R3: root_info stores an all-zero key",
        "row": "B-R3 round: `root_info` stores an all-zero key (x509/src/issue.rt)",
        "file": "x509/src/issue.rt",
        "target": "//x509:pki_x509",
        "edits": [
            ("    public.extend_from_slice(key);\n    IssuerInfo { id: id, name: crate::root_name(run)",
             "    let zero: [u8; 2592] = [0u8; 2592];\n    public.extend_from_slice(&zero);\n    IssuerInfo { id: id, name: crate::root_name(run)"),
        ],
        "expect": "caught-by-proof",
    },
    {
        "name": "B-R3 twin: refused_kind d = cond (exts_absent d) 3 1",
        "row": "B-R3 round: twin `refused_kind d = cond (exts_absent d) 3 1` (spec/specs/Decode.antt)",
        "file": "spec/specs/Decode.antt",
        "target": "//spec:pki_spec",
        "edits": [
            ("refused_kind d = cond (alg_unsupported d) 2 (cond (exts_absent d) 3 1)",
             "refused_kind d = cond (exts_absent d) 3 1"),
        ],
        "expect": "caught-by-proof",
    },
    {
        "name": "B-R3 twin: refused_kind d = cond (alg_unsupported d) 2 1",
        "row": "B-R3 round: twin `refused_kind d = cond (alg_unsupported d) 2 1` (spec/specs/Decode.antt)",
        "file": "spec/specs/Decode.antt",
        "target": "//spec:pki_spec",
        "edits": [
            ("refused_kind d = cond (alg_unsupported d) 2 (cond (exts_absent d) 3 1)",
             "refused_kind d = cond (alg_unsupported d) 2 1"),
        ],
        "expect": "caught-by-proof",
    },
    {
        "name": "B-R3 twin: wf_core m = wf_base m",
        "row": "B-R3 round: twin `wf_core m = wf_base m` (spec/specs/Decode.antt)",
        "file": "spec/specs/Decode.antt",
        "target": "//spec:pki_spec",
        "edits": [
            ("wf_core m = wf_base m && ext_oids_ok m.exts",
             "wf_core m = wf_base m"),
        ],
        "expect": "caught-by-proof",
    },
    {
        "name": "B-R3 twin: path_check min -> max (Path.antt)",
        "row": "B-R3 round: twin path `min` → `max` (spec/specs/Path.antt path_check); `max` is also added to the Prelude import, which never named it",
        "file": "spec/specs/Path.antt",
        "target": "//spec:pki_spec",
        "edits": [
            ("ltb, min, not, take,",
             "ltb, max, min, not, take,"),
            ("        None ↦ Some (min (refused_kind leaf) (refused_kind int))",
             "        None ↦ Some (max (refused_kind leaf) (refused_kind int))"),
        ],
        "expect": "caught-by-proof",
    },
    {
        "name": "B-R3 twin: models_check WrongAnchor Some 5 -> Some 1 (Path.antt)",
        "row": "B-R3 round: twin `models_check` WrongAnchor `Some 5` → `Some 1` (spec/specs/Path.antt)",
        "file": "spec/specs/Path.antt",
        "target": "//spec:pki_spec",
        "edits": [
            ("    (cond (not (same i.issuer a.subject)) (Some 5)",
             "    (cond (not (same i.issuer a.subject)) (Some 1)"),
        ],
        "expect": "caught-by-proof",
    },
    {
        "name": "B-R3 code: wf_core_fields without ext_oids_ok (decode)",
        "row": "B-R3 round: code `wf_core_fields` without `ext_oids_ok` (decode/src/lib.rt)",
        "file": "decode/src/lib.rt",
        "target": "//decode:pki_decode",
        "edits": [
            ("        && m.exts.len() != 0 && ext_oids_ok(&m.exts)",
             "        && m.exts.len() != 0"),
        ],
        "expect": "caught-by-proof",
    },
    {
        "name": "B-R3 code: refused_kind returns 1 for an unsupported algorithm (decode)",
        "row": "B-R3 round: code `refused_kind` returns 1 for an unsupported algorithm (decode/src/lib.rt)",
        "file": "decode/src/lib.rt",
        "target": "//decode:pki_decode",
        "edits": [
            ("            {\n                2\n            } else if !has {",
             "            {\n                1\n            } else if !has {"),
        ],
        "expect": "caught-by-proof",
    },
    {
        "name": "B-R3 code: anchor_of stores the subject as SPKI (validate)",
        "row": "B-R3 round: code `anchor_of` stores the subject as SPKI (validate/src/lib.rt)",
        "file": "validate/src/lib.rt",
        "target": "//validate:pki_validate",
        "edits": [
            ("spki: spki87(m.key()) }",
             "spki: copy(m.subject()) }"),
        ],
        "expect": "caught-by-proof",
    },
    {
        "name": "B-R3 code: validate_server hashes anchor.subject (validate)",
        "row": "B-R3 round: code `validate_server` hashes `anchor.subject` (validate/src/lib.rt)",
        "file": "validate/src/lib.rt",
        "target": "//validate:pki_validate",
        "edits": [
            ("    sha2::sha384(&anchor.spki, &mut h);",
             "    sha2::sha384(&anchor.subject, &mut h);"),
        ],
        "expect": "caught-by-proof",
    },

    # ── Part B: exact records (docs/plants/*.txt), diffs re-anchored on the current source ──
    {
        "name": "B-CR9: signature() returns the DER",
        "row": "B-R4 reproducible records: docs/plants/B-CR9-signature-returns-the-DER.txt; covers Session-1 block 1 'B-CR9 IssuedCertificate::signature returns the DER'",
        "file": "pki/src/lib.rt",
        "target": "//pki:pki_api",
        "edits": [
            ("        self.signature.as_slice()",
             "        self.der.as_slice()"),
        ],
        "expect": "caught-by-proof",
    },
    {
        "name": "B-R4 binding: issue_by_intermediate signs on a mismatch and returns the signing error",
        "row": "B-R4 reproducible records: docs/plants/B-R4-binding-issue-by-intermediate-signs-on-a-mismatch-and-r.txt",
        "file": "pki/src/lib.rt",
        "target": "//pki:pki_api",
        "edits": [
            ("    if p.role() != 2u8 || !same_bytes(p.issuer_public(), &kp) {\n        return Err(IssueRefusal::Binding);\n    }\n    prove! { (p.5 ≡ k.now) × (p.4 ≡ 2) };\n    let at: usize = log.len();\n    match sig::sign_tbs_intermediate(log, k, p.tbs(), rnd) {\n        Ok(signature) => Ok(assemble(log, p, &signature, at, &k.public_key(), issuer)),",
             "    let mismatched: bool = p.role() != 2u8 || !same_bytes(p.issuer_public(), &kp);\n    let at: usize = log.len();\n    match sig::sign_tbs_intermediate(log, k, p.tbs(), rnd) {\n        Ok(signature) => {\n            if mismatched {\n                unreachable!();\n            }\n            Ok(assemble(log, p, &signature, at, &k.public_key(), issuer))\n        }"),
        ],
        "expect": "caught-by-proof",
    },
    {
        "name": "B-R4 binding: issue_by_root signs on a mismatch and returns the signing error",
        "row": "B-R4 reproducible records: docs/plants/B-R4-binding-issue-by-root-signs-on-a-mismatch-and-returns-t.txt",
        "file": "pki/src/lib.rt",
        "target": "//pki:pki_api",
        "edits": [
            ("    if p.role() > 1u8 || !same_bytes(p.issuer_public(), &kp) {\n        return Err(IssueRefusal::Binding);\n    }\n    prove! { (p.5 ≡ k.now) × ((p.4 ≡ 0) ⊎ (p.4 ≡ 1)) };\n    let at: usize = log.len();\n    match sig::sign_tbs_root(log, k, p.tbs(), rnd) {\n        Ok(signature) => Ok(assemble(log, p, &signature, at, &k.public_key(), issuer)),",
             "    let mismatched: bool = p.role() > 1u8 || !same_bytes(p.issuer_public(), &kp);\n    let at: usize = log.len();\n    match sig::sign_tbs_root(log, k, p.tbs(), rnd) {\n        Ok(signature) => {\n            if mismatched {\n                unreachable!();\n            }\n            Ok(assemble(log, p, &signature, at, &k.public_key(), issuer))\n        }"),
        ],
        "expect": "caught-by-proof",
    },
    {
        "name": "Mandatory B: CSR CA extension accepted (re-encoding check dropped in decode_cri)",
        "row": "B-R4 reproducible records: docs/plants/Mandatory-B-CSR-CA-extension-accepted-re-encoding-check-drop.txt; covers Session-1 block 2 'Mandatory (B) a CSR CA extension accepted' and the B-R2 finding 12 re-plant `same_bytes(&e, c) || true`",
        "file": "csr/src/lib.rt",
        "target": "//csr:pki_csr",
        "edits": [
            ("            if same_bytes(&e, c) {",
             "            if same_bytes(&e, c) || true {"),
        ],
        "expect": "caught-by-proof",
    },
    {
        "name": "Mandatory B: SAN compared as a prefix of the expected name",
        "row": "B-R4 reproducible records: docs/plants/Mandatory-B-SAN-compared-as-a-prefix-of-the-expected-name.txt; covers Session-1 block 4 'Mandatory (B) SAN compared as a prefix of expected'",
        "file": "decode/src/lib.rt",
        "target": "//decode:pki_decode",
        "edits": [
            ("            Some(n) => same(&n, expected),",
             "            Some(n) => n.len() <= expected.len() && same(&n, &expected[..n.len()]),"),
        ],
        "expect": "caught-by-proof",
    },
    {
        "name": "Mandatory B: non-minimal length 0x81 0x7f accepted by the reader",
        "row": "B-R4 reproducible records: docs/plants/Mandatory-B-non-minimal-length-0x81-0x7f-accepted-by-the-rea.txt; covers Session-1 block 1 'Mandatory (B) non-minimal long-form length accepted (0x81 0x7f)'",
        "file": "der/src/lib.rt",
        "target": "//der:pki_der",
        "edits": [
            ("        if x < 128u8 {",
             "        if x < 127u8 {"),
        ],
        "expect": "caught-by-proof",
    },
    {
        "name": "Mandatory B: non-minimal length accepted in the twin read_len1",
        "row": "B-R4 reproducible records: docs/plants/Mandatory-B-non-minimal-length-accepted-in-the-twin-read-len.txt; covers Session-1 block 1 'Mandatory (B) non-minimal length accepted, twin'",
        "file": "der/specs/Der.antt",
        "target": "//der:pki_der",
        "edits": [
            ("read_len1 (x ∷ r) = cond (leb 128 x && ltb x 256) (Some (x, r)) None",
             "read_len1 (x ∷ r) = cond (leb 127 x && ltb x 256) (Some (x, r)) None"),
        ],
        "expect": "caught-by-proof",
    },
    {
        "name": "Mandatory B: signed span end + 1",
        "row": "B-R4 reproducible records: docs/plants/Mandatory-B-signed-span-end-1.txt; covers Session-1 block 1 'Mandatory (B) signed span off by one: span end + 1'",
        "file": "span/src/lib.rt",
        "target": "//span:pki_span",
        "edits": [
            ("                Some((a, c)) => Some((e, a, c)),",
             "                Some((a, c)) => Some((e + 1usize, a, c)),"),
        ],
        "expect": "caught-by-proof",
    },
    {
        "name": "Mandatory B: signed span start + 1",
        "row": "B-R4 reproducible records: docs/plants/Mandatory-B-signed-span-start-1.txt; covers Session-1 block 1 'Mandatory (B) signed span off by one: span start + 1'",
        "file": "span/src/lib.rt",
        "target": "//span:pki_span",
        "edits": [
            ("                Some((b, a, c)) => Some((s, b, a, c)),",
             "                Some((b, a, c)) => Some((s + 1usize, b, a, c)),"),
        ],
        "expect": "caught-by-proof",
    },
    {
        "name": "Mandatory B twin: CSR CA extension accepted (twin re-encoding check dropped)",
        "row": "B-R4 reproducible records: docs/plants/Mandatory-B-twin-CSR-CA-extension-accepted-twin-re-encoding.txt; covers Twin plants (B-R3 finding 5) 'Mandatory (B) a CSR CA extension accepted'",
        "file": "spec/specs/Csr.antt",
        "target": "//spec:pki_spec",
        "edits": [
            ("decode_cri c = obind (fields_of c) (λ f. cond (eqb (length f.0) 1952 && same (encode_cri f.0 f.1 f.2) c) (Some f) None)",
             "decode_cri c = obind (fields_of c) (λ f. cond (eqb (length f.0) 1952) (Some f) None)"),
        ],
        "expect": "caught-by-proof",
    },
    {
        "name": "Mandatory B twin: Framed Ok without the anchor-signature entry e0",
        "row": "B-R4 reproducible records: docs/plants/Mandatory-B-twin-Framed-Ok-without-the-anchor-signature-entr.txt; covers Twin plants (B-R3 finding 5) 'Mandatory (B) the anchor signature skipped' (and stands for Session-1 block 4's inconclusive code row)",
        "file": "validate/specs/Lib.antt",
        "target": "//validate:pki_validate",
        "edits": [
            ("    ⊎ ((length old + 2 ≤ limit) × (new ≡ old ++ [ e0 a c true, e1 c true ])",
             "    ⊎ ((length old + 2 ≤ limit) × (new ≡ old ++ [ e1 c true ])"),
        ],
        "expect": "caught-by-proof",
    },
    {
        "name": "Mandatory crypto consumer: assemble cites index 0 (an entry from before the operation)",
        "row": "B-R4 reproducible records: docs/plants/Mandatory-crypto-consumer-assemble-cites-index-0-an-entry-fr.txt; covers Session-1 block 1 'Mandatory (crypto consumer) assemble cites index 0'",
        "file": "pki/src/lib.rt",
        "target": "//pki:pki_api",
        "edits": [
            ("    match sig::sign_tbs_root(log, k, p.tbs(), rnd) {\n        Ok(signature) => Ok(assemble(log, p, &signature, at, &k.public_key(), issuer)),",
             "    match sig::sign_tbs_root(log, k, p.tbs(), rnd) {\n        Ok(signature) => Ok(assemble(log, p, &signature, 0usize, &k.public_key(), issuer)),"),
        ],
        "expect": "caught-by-proof",
    },
    {
        "name": "Mandatory crypto consumer: e1 under a different key (the anchor key)",
        "row": "B-R4 reproducible records: docs/plants/Mandatory-crypto-consumer-e1-under-a-different-key-the-ancho.txt; covers Session-1 block 4 'Mandatory (crypto consumer) an entry under a different key'",
        "file": "validate/src/lib.rt",
        "target": "//validate:pki_validate",
        "edits": [
            ("    let ok1 = sig::verify_tbs(log, &ik, &leaf_der[facts.leaf_tbs_start..facts.leaf_tbs_end], &s1);",
             "    let ok1 = sig::verify_tbs(log, &anchor.key, &leaf_der[facts.leaf_tbs_start..facts.leaf_tbs_end], &s1);"),
        ],
        "expect": "caught-by-proof",
    },
    {
        "name": "Mandatory crypto consumer: an entry from before the operation (the peer cites index 0)",
        "row": "B-R4 reproducible records: docs/plants/Mandatory-crypto-consumer-peer-cites-index-0-an-entry-from-before.txt; covers Session-1 block 4 'Mandatory (crypto consumer) the peer cites index 0'",
        "file": "validate/src/lib.rt",
        "target": "//validate:pki_validate",
        "edits": [
            ("        entries: (n, n + 1),",
             "        entries: (0, n + 1),"),
        ],
        "expect": "caught-by-proof",
    },
    {
        "name": "Mandatory crypto consumer: the CSR signed over the CRI without its first octet",
        "row": "B-R4 reproducible records: docs/plants/Mandatory-crypto-consumer-the-CSR-signed-over-the-CRI-withou.txt; covers Session-1 block 1 'Mandatory (crypto consumer) the CSR signed over a CRI off by one'",
        "file": "pki/src/lib.rt",
        "target": "//pki:pki_api",
        "edits": [
            ("    match sig::sign_csr(log, k, cri.as_slice(), rnd) {",
             "    match sig::sign_csr(log, k, &cri.as_slice()[1..], rnd) {"),
        ],
        "expect": "caught-by-proof",
    },
    {
        "name": "Mandatory crypto consumer: the leaf signed over the TBS without its first octet",
        "row": "B-R4 reproducible records: docs/plants/Mandatory-crypto-consumer-the-leaf-signed-over-the-TBS-witho.txt; covers Session-1 block 1 'Mandatory (crypto consumer) the leaf signed over the TBS without its first octet'",
        "file": "pki/src/lib.rt",
        "target": "//pki:pki_api",
        "edits": [
            ("    match sig::sign_tbs_intermediate(log, k, p.tbs(), rnd) {",
             "    match sig::sign_tbs_intermediate(log, k, &p.tbs()[1..], rnd) {"),
        ],
        "expect": "caught-by-proof",
    },
    {
        "name": "Mandatory crypto consumer twin: Framed Ok with a failed e1",
        "row": "B-R4 reproducible records: docs/plants/Mandatory-crypto-consumer-twin-Framed-Ok-with-a-failed-e1.txt; covers Twin plants (B-R3 finding 5) 'Mandatory (crypto consumer) a decision without its ok entry' (and stands for Session-1 block 4's inconclusive code row)",
        "file": "validate/specs/Lib.antt",
        "target": "//validate:pki_validate",
        "edits": [
            ("    ⊎ ((length old + 2 ≤ limit) × (new ≡ old ++ [ e0 a c true, e1 c true ])",
             "    ⊎ ((length old + 2 ≤ limit) × (new ≡ old ++ [ e0 a c true, e1 c false ])"),
        ],
        "expect": "caught-by-proof",
    },
    {
        "name": "Mandatory crypto consumer: verify_csr accepts without its ok entry",
        "row": "B-R4 reproducible records: docs/plants/Mandatory-crypto-consumer-verify-csr-accepts-without-its-ok.txt; covers Session-1 block 2 'Mandatory (crypto consumer) verify_csr accepts without its ok entry'",
        "file": "csr/src/lib.rt",
        "target": "//csr:pki_csr",
        "edits": [
            ("            if ok {",
             "            if ok || true {"),
        ],
        "expect": "caught-by-proof",
    },
    {
        "name": "Mandatory crypto consumer: verify_csr's entry over a different message (CRI span a + 1)",
        "row": "B-R4 reproducible records: docs/plants/Mandatory-crypto-consumer-verify-csr-s-entry-over-a-differen.txt; covers Session-1 block 2 'Mandatory (crypto consumer) the Verify entry over a different message'",
        "file": "csr/src/lib.rt",
        "target": "//csr:pki_csr",
        "edits": [
            ("            let ok: bool = sig::verify_csr_sig(log, &pk, inner(der, a, b), &sg);",
             "            let ok: bool = sig::verify_csr_sig(log, &pk, inner(der, a + 1usize, b), &sg);"),
        ],
        "expect": "caught-by-proof",
    },
    {
        "name": "check_enrolled ignores the key (name-stable: compares the key with itself)",
        "row": "B-R4 reproducible records: docs/plants/check-enrolled-ignores-the-key-name-stable-compares-the-key.txt; covers Session-1 block 1 'check_enrolled ignores the key' and B-R2 round 'check_enrolled ignoring the key'",
        "file": "validate/src/lib.rt",
        "target": "//validate:pki_validate",
        "edits": [
            ("    same(&p.leaf_der, expected_der) && same(&k, &e)",
             "    same(&p.leaf_der, expected_der) && same(&k, &k)"),
        ],
        "expect": "caught-by-proof",
    },
    {
        "name": "twin: a full log after e0 framed as BadSignature (W0-D2-1)",
        "row": "B-R4 reproducible records: docs/plants/twin-a-full-log-after-e0-framed-as-BadSignature-W0-D2-1.txt; covers Twin plants (B-R3 finding 5) 'a full log after e0 framed as BadSignature'",
        "file": "validate/specs/Lib.antt",
        "target": "//validate:pki_validate",
        "edits": [
            ("    ⊎ ((length old + 1 ≡ limit) × (r ≡ Err LogFull) × (new ≡ old ++ [ e0 a c true ]))",
             "    ⊎ ((length old + 1 ≡ limit) × (r ≡ Err BadSignature) × (new ≡ old ++ [ e0 a c true ]))"),
        ],
        "expect": "caught-by-proof",
    },
]

# Records not included (part B exclusions):
#   docs/plants/B-R4-control-the-same-issue-by-root-plant-against-the-old-co.txt
#       "B-R4 control: the same issue_by_root plant against the old contracts (ef67e27
#       pki/src/lib.rt)", NOT-CAUGHT as intended; its diff is against ef67e27's pki/src/lib.rt
#       (blob c1e1bc3), not the current file.
#   docs/plants/Mandatory-B-name-stable-the-anchor-signature-s-verdict-ignor.txt
#       "Mandatory B (name-stable): the anchor signature's verdict ignored", INCONCLUSIVE.
#   docs/plants/Mandatory-B-the-intermediate-s-signature-under-the-anchor-ke.txt
#       "Mandatory B: the intermediate's signature under the anchor key skipped", INCONCLUSIVE.
#   docs/plants/Mandatory-crypto-consumer-name-stable-validate-server-accept.txt
#       "Mandatory crypto consumer (name-stable): validate_server accepts without the leaf's ok
#       entry", INCONCLUSIVE.
#   docs/plants/Mandatory-crypto-consumer-validate-server-accepts-without-th.txt
#       "Mandatory crypto consumer: validate_server accepts without the leaf's ok entry",
#       INCONCLUSIVE.
#   docs/plants/check-enrolled-ignores-the-key-validate-src-lib-rt.txt
#       "check_enrolled ignores the key (validate/src/lib.rt)", INCONCLUSIVE.
#
# Prose rows not repeated in part A because a record covers them:
#   Session-1 block 1: span start + 1, span end + 1, 0x81 0x7f reader, twin read_len1, assemble
#     cites index 0, leaf over the TBS without its first octet, CSR over a CRI off by one (the
#     record: without its first octet), check_enrolled ignores the key (the name-stable record),
#     B-CR9.
#   Session-1 block 2: CSR CA extension accepted (the session-1 wording "re-encoding compared by
#     length only" was replaced by the B-R2 finding 12 re-plant `|| true`, which the record
#     re-runs), verify_csr without its ok entry, Verify entry over a different message.
#   Session-1 block 4: SAN prefix (code), e1 under a different key, the peer cites index 0; the
#     intermediate's signature skipped and accepts without its ok entry have only INCONCLUSIVE
#     code records, so their property is re-run in the twin by the two Framed records.
#   B-R2 finding 12: `same_bytes(&e, c) || true` (the CSR CA extension record).
#   B-R2 round: check_enrolled ignoring the key (the name-stable record).
#   Twin plants (B-R3 finding 5): CSR CA extension (twin), Framed Ok without e0, Framed Ok with
#     a failed e1, a full log after e0 framed as BadSignature.


PLANTS = ROUND + CATALOGUE


def main():
    if len(sys.argv) < 2:
        raise SystemExit(__doc__)
    copy = pathlib.Path(sys.argv[1]).resolve()
    if copy == ROOT:
        raise SystemExit("replant: COPY must be a disposable copy, not this checkout")
    prefixes = sys.argv[2:]
    names = [p["name"] for p in PLANTS]
    assert len(set(names)) == len(names), "plant names must be unique"
    env = dict(os.environ, PLANT_RECORDS=str(ROOT / "docs" / "plants"))
    counts = {}
    for p in PLANTS:
        if prefixes and not any(p["name"].startswith(x) for x in prefixes):
            continue
        (old, new), more = p["edits"][0], p["edits"][1:]
        args = ["tools/plant.sh", p["file"], p["target"], old, new, p["name"]]
        for o, n in more:
            args += [o, n]
        r = subprocess.run(args, cwd=copy, env=env, capture_output=True, text=True)
        lines = r.stdout.strip().splitlines()
        if r.returncode != 0 or not lines:
            line = "NOT-APPLIED (exit %d) | %s | %s | %s" % (r.returncode, p["name"], p["file"], r.stderr.strip()[-200:])
            verdict = "NOT-APPLIED"
        else:
            line = lines[-1]
            verdict = line.split(" | ")[0]
        counts[verdict] = counts.get(verdict, 0) + 1
        mark = "" if verdict == p["expect"] else "MISMATCH (expected %s) " % p["expect"]
        print(mark + line, flush=True)
    print("counts: " + ", ".join("%s %d" % kv for kv in sorted(counts.items())))


if __name__ == "__main__":
    main()
