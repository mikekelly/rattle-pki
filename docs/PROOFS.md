# Proofs and planted bugs

Every bug below was planted as an exact text replacement, checked with the crate's trial
(`tools/b run //PKG:CRATE.dev`), and reverted. "Caught by proof" means the trial refused the
build (a goal the tactic could not prove, or a hand-written answer that no longer type-checks
because the claim is false). None was caught by neither. All are proof plants on the source; no
surrogate executable experiment is counted here (the executable is checked by the tests).

**Since the roadmap round, every plant is rerunnable.** `tools/replant.py` holds every row of
this file as exact replacements against the current code, and re-runs them through
`tools/plant.sh` in a disposable copy ([REPRODUCING.md](REPRODUCING.md)). Its run is the first
section below, with a record of each plant in [plants/](plants/); the sections after it are the
history of how each plant was first measured, and keep their own wording.

**Two kinds of earlier record (B-R4 finding 13).**

- **Reproducible records** (the section "B-R4: reproducible records" at the end): made by
  `tools/plant.sh` in a disposable worktree, which no other build read.
  Each has a file in `docs/plants/` with the plant's exact diff against the committed source and
  the trial's refusal diagnostic. The mandatory plants of every earlier round were re-run this
  way at the B-R4 revision, so each has a record. Five of those runs are inconclusive, and their
  properties are shown only in the twin (see that section).
- **Session-1 history** (every other table): the outcome as observed then, in prose. The exact
  replacement and the diagnostic were not retained, except for the rows that name
  `tools/plant.sh`, whose verdict lines are quoted. Those plants were made in the `rattle-pki`
  checkout itself or in the worker worktree, before the rule that plants go only in a disposable
  worktree. No other build read the checkout during a plant, but that was not enforced.

## Roadmap round: every plant re-run (21 Dec)

Made on 21 Dec, 12:03–12:11 UTC, by `tools/replant.py` in a disposable clone at `922d24d` (the
code of the roadmap round's contracts, with `serial8`, `assemble`'s `bound` and the round-trip
lemmas), which no other build read, with the shared disk cache; the plant on `assemble`'s `bound` was added
and run the same way at `99e0e84`, and the two trailing-octets plants at `b802a37`, after
`tools/plant.sh` stopped counting a refusal at a removed goal's name as a catch. **111 plants: 106
caught by proof, 2 caught by the checker (the two linearity rows, as recorded in session 1), and
3 inconclusive.** No plant passed its trial.

- **The five B-R4 plants that were inconclusive are now conclusive** (`R5 …` rows). Each B-R4
  version removed or rewrote the very step whose fact a hand proof names, so the trial stopped at
  a missing name. The new versions keep every step's name and change only its meaning: the
  verdict of e0 or e1 is shadowed by `ok || true`; the call of e0 or e1 goes to a planted no-op
  `verify_tbs` beside `validate_server` that records nothing and answers true (the check
  skipped, "true in place of the check"); `check_enrolled` reads the expected key in place of the
  peer's. Each is refused where the property is used: the Ok path's framing proof needs
  `e0 a c true` (or `e1 c true`) and meets the shadowed value, or needs the entry in the log and
  meets the unchanged log; `check_enrolled`'s proof needs the peer's key and meets the expected
  one. The B-R4 records are kept as history.
- **Three plain removals stay inconclusive, each with a conclusive name-stable twin.** Removing
  the unused-bits test in `sig_at` and the end-of-input test in `split_core` (session 1), and
  replacing `root.public()` by `key` in `prepare_intermediate` (B-R3 round), remove the facts or
  return paths that a hand proof names. Their name-stable versions (the test reads the
  signature's last octet instead of the unused-bits octet; `n` is shadowed by `e`; the root's key
  is read and then shadowed by the intermediate's own) are caught by proof.
- **The roadmap round's own theorems.** `round-trip-producers` and `issued-chain` refuse a
  vacuous premise in place of "the root info names the root", the leaf's Verify entry stated
  under the root key, and a leaf time premise one second wider. The preparers' `serial8` refuses
  a `SerialAlloc` whose range no longer stops at 2^63, and a 7-octet bound for the intermediate.
  `assemble`'s `bound` is the first goal left open when `issue_by_root` checks only the role and
  drops its claim of the binding (`R5 assemble bound`); with the claim kept, the B-R3 round's
  plant stops at the claim itself.

| Plant | Trial | Verdict | Record | First refusal line |
|---|---|---|---|---|
| R5 Mandatory B (name-stable, shadowed): the anchor signature's verdict ignored | `//validate:pki_validate` | caught-by-proof | [R5-Mandatory-B-name-stable-shadowed-the-…](plants/R5-Mandatory-B-name-stable-shadowed-the-anchor-signature-s-verdict-ignored.txt) | as printed, the two types first differ where one has known.verify_tbs-ok0.result (expected), right after e0… |
| R5 Mandatory B (name-stable): the anchor signature check skipped (no-op verify_tbs) | `//validate:pki_validate` | caught-by-proof | [R5-Mandatory-B-name-stable-the-anchor-si…](plants/R5-Mandatory-B-name-stable-the-anchor-signature-check-skipped-no-op-verify-tbs.txt) | expected type known.args.log.old.entries ≡ ?2 this_target known two sn, but this has type known.args.log.ol… |
| R5 Mandatory crypto consumer (name-stable, shadowed): the leaf's verdict ignored | `//validate:pki_validate` | caught-by-proof | [R5-Mandatory-crypto-consumer-name-stable…](plants/R5-Mandatory-crypto-consumer-name-stable-shadowed-the-leaf-s-verdict-ignored.txt) | as printed, the two types first differ where one has known.verify_tbs-ok1.result (expected), right after e1… |
| R5 Mandatory crypto consumer (name-stable): true in place of the leaf's check | `//validate:pki_validate` | caught-by-proof | [R5-Mandatory-crypto-consumer-name-stable…](plants/R5-Mandatory-crypto-consumer-name-stable-true-in-place-of-the-leaf-s-check.txt) | expected type known.borrow-verify_tbs.new.entries ≡ ?1 this_target known two sn |
| R5 check_enrolled ignores the peer's key (name-stable: the expected key read twice) | `//validate:pki_validate` | caught-by-proof | [R5-check-enrolled-ignores-the-peer-s-key…](plants/R5-check-enrolled-ignores-the-peer-s-key-name-stable-the-expected-key-read-twice.txt) | expected type known.fields_of-p.leaf_public ≡ ?1 this_target known, but this has type known.args.expected_p… |
| R5 S1 (name-stable): the unused-bits test reads the signature's last octet (span sig_at) | `//span:pki_span` | caught-by-proof | [R5-S1-name-stable-the-unused-bits-test-r…](plants/R5-S1-name-stable-the-unused-bits-test-reads-the-signature-s-last-octet-span-sig-at.txt) | expected type get_elem? known.args.der.now way.in-Some.field-0.1 ≡ Some (?1 this_target known t way) |
| R5 B-R3 (name-stable): prepare_intermediate records its own key as issuer key | `//x509:pki_x509` | caught-by-proof | [R5-B-R3-name-stable-prepare-intermediate…](plants/R5-B-R3-name-stable-prepare-intermediate-records-its-own-key-as-issuer-key.txt) | list the missing equation with its arguments, or rewrite by rw or simp; list the hypothesis that the call n… |
| R5 S1 (name-stable): trailing octets after the outer SEQUENCE accepted (n shadowed by e) | `//span:pki_span` | caught-by-proof | [R5-S1-name-stable-trailing-octets-after-…](plants/R5-S1-name-stable-trailing-octets-after-the-outer-SEQUENCE-accepted-n-shadowed-by-e.txt) | computed as far as they go, the two types are way.in-Some.field-0.2 ≡ ?1 this_target known way (expected) a… |
| R5 round trip: issued-chain without the premise that the root info names the root | `//validate:pki_validate` | caught-by-proof | [R5-round-trip-issued-chain-without-the-p…](plants/R5-round-trip-issued-chain-without-the-premise-that-the-root-info-names-the-root.txt) | as printed, the two types first differ where one has root_name run (expected), at the start, and the other … |
| R5 round trip: issued-chain claims e1 under the root key | `//validate:pki_validate` | caught-by-proof | [R5-round-trip-issued-chain-claims-e1-und…](plants/R5-round-trip-issued-chain-claims-e1-under-the-root-key.txt) | expected type record {op = Verify; purpose = CertIssue; public = (int_of ri runi si ni ik).key; message = e… |
| R5 round trip: round-trip-producers admits the leaf's notAfter + 1 | `//validate:pki_validate` | caught-by-proof | [R5-round-trip-round-trip-producers-admit…](plants/R5-round-trip-round-trip-producers-admits-the-leaf-s-notAfter-1.txt) | expected type t ≤ min (nl + 86400) ii.4, but this has type t ≤ min (nl + 86400) ii.4 + 1 — omega may prove … |
| R5 assemble bound: issue_by_root without the key comparison and its claim | `//pki:pki_api` | caught-by-proof | [R5-assemble-bound-issue-by-root-without-…](plants/R5-assemble-bound-issue-by-root-without-the-key-comparison-and-its-claim.txt) | issue_by_root has goals that its tactic doesn't prove |
| R5 serial8: SerialAlloc's range widened to 2^64 | `//x509:pki_x509` | caught-by-proof | [R5-serial8-SerialAlloc-s-range-widened-t…](plants/R5-serial8-SerialAlloc-s-range-widened-to-2-64.txt) | prove a part of the goal as a lemma of its own, with fewer hypotheses in reach; name the hypotheses that th… |
| R5 serial8: prepare_intermediate claims 7 octets | `//x509:pki_x509` | caught-by-proof | [R5-serial8-prepare-intermediate-claims-7…](plants/R5-serial8-prepare-intermediate-claims-7-octets.txt) | issue-prepare_intermediate has goals that its tactic doesn't prove |
| S1: signature accepted with a non-zero unused-bits octet (span sig_at) | `//span:pki_span` | INCONCLUSIVE (exit 1) | [S1-signature-accepted-with-a-non-zero-un…](plants/S1-signature-accepted-with-a-non-zero-unused-bits-octet-span-sig-at.txt) | record {in-Some : record {field-0 : TupleOf (cons ℕ (cons ℕ (cons ℕ (nil {A = Type 0})))); is : Equal {𝓁} (… |
| S1: trailing octets after the outer SEQUENCE accepted (span split_core) | `//span:pki_span` | INCONCLUSIVE (exit 1) | [S1-trailing-octets-after-the-outer-SEQUE…](plants/S1-trailing-octets-after-the-outer-SEQUENCE-accepted-span-split-core.txt) | module Rattle.pki_span.crate.needs has no split_core-returns-then-e-n-goal that can be named from here (nam… |
| S1: wrong high-tag test, 30 for 31 (der tlv_span) | `//der:pki_der` | caught-by-proof | [S1-wrong-high-tag-test-30-for-31-der-tlv…](plants/S1-wrong-high-tag-test-30-for-31-der-tlv-span.txt) | tlv_span has goals that its tactic doesn't prove |
| S1: 0x83 length read as 0x82 (der read_len_at) | `//der:pki_der` | caught-by-proof | [S1-0x83-length-read-as-0x82-der-read-len…](plants/S1-0x83-length-read-as-0x82-der-read-len-at.txt) | read_len_at has goals that its tactic doesn't prove |
| S1: x == 1 for x == 0 on a 0x82 length (der read_len_at) | `//der:pki_der` | caught-by-proof | [S1-x-1-for-x-0-on-a-0x82-length-der-read…](plants/S1-x-1-for-x-0-on-a-0x82-length-der-read-len-at.txt) | read_len_at has goals that its tactic doesn't prove |
| S1: contents filling the buffer refused (der tlv_span) | `//der:pki_der` | caught-by-proof | [S1-contents-filling-the-buffer-refused-d…](plants/S1-contents-filling-the-buffer-refused-der-tlv-span.txt) | tlv_span has goals that its tactic doesn't prove |
| S1: pad octet pushed as 1 (der push_int_pos) | `//der:pki_der` | caught-by-proof | [S1-pad-octet-pushed-as-1-der-push-int-po…](plants/S1-pad-octet-pushed-as-1-der-push-int-pos.txt) | push_int_pos has goals that its tactic doesn't prove |
| S1: n < 255 in push_len (der writer) | `//der:pki_der` | caught-by-proof | [S1-n-255-in-push-len-der-writer](plants/S1-n-255-in-push-len-der-writer.txt) | push_len has goals that its tactic doesn't prove |
| S1: day + 1 in civil (time) | `//time:pki_time` | caught-by-proof | [S1-day-1-in-civil-time](plants/S1-day-1-in-civil-time.txt) | civil has goals that its tactic doesn't prove |
| S1: a false month bound (time civil ensures small) | `//time:pki_time` | caught-by-proof | [S1-a-false-month-bound-time-civil-ensure…](plants/S1-a-false-month-bound-time-civil-ensures-small.txt) | civil has goals that its tactic doesn't prove |
| S1: Some(t + 1) in parse_utc (time) | `//time:pki_time` | caught-by-proof | [S1-Some-t-1-in-parse-utc-time](plants/S1-Some-t-1-in-parse-utc-time.txt) | parse_utc has goals that its tactic doesn't prove |
| S1: field-range check dropped (time parse_utc) | `//time:pki_time` | caught-by-proof | [S1-field-range-check-dropped-time-parse-…](plants/S1-field-range-check-dropped-time-parse-utc.txt) | parse_utc has goals that its tactic doesn't prove |
| S1: trailing - accepted (dns canonical) | `//dns:pki_dns` | caught-by-proof | [S1-trailing-accepted-dns-canonical](plants/S1-trailing-accepted-dns-canonical.txt) | list a lemma about the terms that it did not look into, or the instance that you need, grind (h a) — grind … |
| S1: xn-- accepted (dns canonical) | `//dns:pki_dns` | caught-by-proof | [S1-xn-accepted-dns-canonical](plants/S1-xn-accepted-dns-canonical.txt) | list a lemma about the terms that it did not look into, or the instance that you need, grind (h a) — grind … |
| S1: 64 for 63 (dns label_ok) | `//dns:pki_dns` | caught-by-proof | [S1-64-for-63-dns-label-ok](plants/S1-64-for-63-dns-label-ok.txt) | label_ok has goals that its tactic doesn't prove |
| S1: leading - read as trailing (dns canonical) | `//dns:pki_dns` | caught-by-proof | [S1-leading-read-as-trailing-dns-canonica…](plants/S1-leading-read-as-trailing-dns-canonical.txt) | list a lemma about the terms that it did not look into, or the instance that you need, grind (h a) — grind … |
| S1 twin: trailing - accepted (Dns.antt label_ok) | `//dns:pki_dns` | caught-by-proof | [S1-twin-trailing-accepted-Dns-antt-label…](plants/S1-twin-trailing-accepted-Dns-antt-label-ok.txt) | as printed, the two types differ only where one has false (expected), right after canonical (97 ∷ 45 ∷ 46 ∷… |
| S1 twin: xn-- accepted (Dns.antt label_ok) | `//dns:pki_dns` | caught-by-proof | [S1-twin-xn-accepted-Dns-antt-label-ok](plants/S1-twin-xn-accepted-Dns-antt-label-ok.txt) | expected type true ≡ false, but this has type true ≡ true |
| S1 twin: 64 for 63 (Dns.antt label_ok) | `//dns:pki_dns` | caught-by-proof | [S1-twin-64-for-63-Dns-antt-label-ok](plants/S1-twin-64-for-63-Dns-antt-label-ok.txt) | expected type true ≡ false, but this has type true ≡ true |
| S1: leaf extension order swapped, EKU before KU (x509 leaf_exts) | `//x509:pki_x509` | caught-by-proof | [S1-leaf-extension-order-swapped-EKU-befo…](plants/S1-leaf-extension-order-swapped-EKU-before-KU-x509-leaf-exts.txt) | leaf_exts has goals that its tactic doesn't prove |
| S1: root SKI over the wrong octets (x509 root_exts) | `//x509:pki_x509` | caught-by-proof | [S1-root-SKI-over-the-wrong-octets-x509-r…](plants/S1-root-SKI-over-the-wrong-octets-x509-root-exts.txt) | root_exts has goals that its tactic doesn't prove |
| S1: 2050 admission guard off by one second (x509 prepare_root) | `//x509:pki_x509` | caught-by-proof | [S1-2050-admission-guard-off-by-one-secon…](plants/S1-2050-admission-guard-off-by-one-second-x509-prepare-root.txt) | record Rattle.pki_x509.crate.needs.issue-prepare_root-known-15 has no field if-t0-ge2524521600 (did you mea… |
| S1: serial counter not advanced (x509 take) | `//x509:pki_x509` | caught-by-proof | [S1-serial-counter-not-advanced-x509-take](plants/S1-serial-counter-not-advanced-x509-take.txt) | issue-impl-SerialCounter-take has goals that its tactic doesn't prove |
| S1: leaf prepared from another issuer's serial token (x509 prepare_leaf_tbs) | `//x509:pki_x509` | caught-by-proof | [S1-leaf-prepared-from-another-issuer-s-s…](plants/S1-leaf-prepared-from-another-issuer-s-serial-token-x509-prepare-leaf-tbs.txt) | issue-prepare_leaf_tbs has goals that its tactic doesn't prove |
| S1: leaf basicConstraints written as cA TRUE (x509 leaf_exts) | `//x509:pki_x509` | caught-by-proof | [S1-leaf-basicConstraints-written-as-cA-T…](plants/S1-leaf-basicConstraints-written-as-cA-TRUE-x509-leaf-exts.txt) | leaf_exts has goals that its tactic doesn't prove |
| S1: leaf notBefore now - 59 (x509 leaf_tbs) | `//x509:pki_x509` | caught-by-proof | [S1-leaf-notBefore-now-59-x509-leaf-tbs](plants/S1-leaf-notBefore-now-59-x509-leaf-tbs.txt) | leaf_tbs has goals that its tactic doesn't prove |
| S1: the entry after the signing one cited, index + 1 (pki issue_by_root) | `//pki:pki_api` | caught-by-proof | [S1-the-entry-after-the-signing-one-cited…](plants/S1-the-entry-after-the-signing-one-cited-index-1-pki-issue-by-root.txt) | as printed, the two types first differ where one has (known.len-at.result + 1) (expected), right after … ; … |
| S1: CSR name compared as a prefix (csr check_csr) | `//csr:pki_csr` | caught-by-proof | [S1-CSR-name-compared-as-a-prefix-csr-che…](plants/S1-CSR-name-compared-as-a-prefix-csr-check-csr.txt) | check_csr has goals that its tactic doesn't prove |
| S1: prohibited key not refused (csr check_csr) | `//csr:pki_csr` | caught-by-proof | [S1-prohibited-key-not-refused-csr-check-…](plants/S1-prohibited-key-not-refused-csr-check-csr.txt) | check_csr has goals that its tactic doesn't prove |
| S1: CRI span off by one, b + 1 (csr check_csr) | `//csr:pki_csr` | caught-by-proof | [S1-CRI-span-off-by-one-b-1-csr-check-csr](plants/S1-CRI-span-off-by-one-b-1-csr-check-csr.txt) | check_csr has goals that its tactic doesn't prove |
| S1: BadSignature reported as LogFull (csr verify_csr) | `//csr:pki_csr` | caught-by-proof | [S1-BadSignature-reported-as-LogFull-csr-…](plants/S1-BadSignature-reported-as-LogFull-csr-verify-csr.txt) | verify_csr has goals that its tactic doesn't prove |
| S1: bootstrap_prepare returns a fresh ACME counter, serial 1 reused (x509) | `//x509:pki_x509` | caught-by-proof | [S1-bootstrap-prepare-returns-a-fresh-ACM…](plants/S1-bootstrap-prepare-returns-a-fresh-ACME-counter-serial-1-reused-x509.txt) | issue-bootstrap_prepare has goals that its tactic doesn't prove |
| S1: the bootstrap leaf's serial taken from the root's counter (x509) | `//x509:pki_x509` | caught-by-proof | [S1-the-bootstrap-leaf-s-serial-taken-fro…](plants/S1-the-bootstrap-leaf-s-serial-taken-from-the-root-s-counter-x509.txt) | expected type known.borrow-take-2.new.0 ≡ ?1 this_target known, but this has type known.in-Some-issuer.fiel… |
| S1: bootstrap validity bound off by one (x509 bootstrap_prepare) | `//x509:pki_x509` | caught-by-proof | [S1-bootstrap-validity-bound-off-by-one-x…](plants/S1-bootstrap-validity-bound-off-by-one-x509-bootstrap-prepare.txt) | issue-bootstrap_prepare has goals that its tactic doesn't prove |
| S1: an extra root serial taken (x509 bootstrap_prepare) | `//x509:pki_x509` | caught-by-checker | [S1-an-extra-root-serial-taken-x509-boots…](plants/S1-an-extra-root-serial-taken-x509-bootstrap-prepare.txt) | a value that can't be dropped is lost here; pass it on, or give its type Drop by a derive or a bound |
| S1: root and intermediate serials swapped (x509 bootstrap_prepare) | `//x509:pki_x509` | caught-by-checker | [S1-root-and-intermediate-serials-swapped…](plants/S1-root-and-intermediate-serials-swapped-x509-bootstrap-prepare.txt) | a value that can't be dropped is lost here; pass it on, or give its type Drop by a derive or a bound |
| S1: prepare_leaf with a key other than the CSR's (pki leaf.rt) | `//pki:pki_api` | caught-by-proof | [S1-prepare-leaf-with-a-key-other-than-th…](plants/S1-prepare-leaf-with-a-key-other-than-the-CSR-s-pki-leaf-rt.txt) | leaf-prepare_leaf has goals that its tactic doesn't prove |
| S1: prepare_leaf with a fixed name instead of the CSR's (pki leaf.rt) | `//pki:pki_api` | caught-by-proof | [S1-prepare-leaf-with-a-fixed-name-instea…](plants/S1-prepare-leaf-with-a-fixed-name-instead-of-the-CSR-s-pki-leaf-rt.txt) | leaf-prepare_leaf has goals that its tactic doesn't prove |
| S1: a wrong refl claim in the DNS agreement file (dns Shared.antt, control) | `//dns:pki_dns` | caught-by-proof | [S1-a-wrong-refl-claim-in-the-DNS-agreeme…](plants/S1-a-wrong-refl-claim-in-the-DNS-agreement-file-dns-Shared-antt-control.txt) | expected type all_digits [] ≡ not (sh.all sh.is_digit []), but this has type all_digits [] ≡ all_digits [] |
| S1: redundant serial 00 accepted (decode serial_ok) | `//decode:pki_decode` | caught-by-proof | [S1-redundant-serial-00-accepted-decode-s…](plants/S1-redundant-serial-00-accepted-decode-serial-ok.txt) | serial_ok has goals that its tactic doesn't prove |
| S1: explicit critical FALSE accepted (decode read_ext) | `//decode:pki_decode` | caught-by-proof | [S1-explicit-critical-FALSE-accepted-deco…](plants/S1-explicit-critical-FALSE-accepted-decode-read-ext.txt) | read_ext has goals that its tactic doesn't prove |
| S1: duplicate extension accepted (decode exts_ok) | `//decode:pki_decode` | caught-by-proof | [S1-duplicate-extension-accepted-decode-e…](plants/S1-duplicate-extension-accepted-decode-exts-ok.txt) | exts_ok has goals that its tactic doesn't prove |
| S1: unknown OID accepted (decode ext_value_ok) | `//decode:pki_decode` | caught-by-proof | [S1-unknown-OID-accepted-decode-ext-value…](plants/S1-unknown-OID-accepted-decode-ext-value-ok.txt) | ext_value_ok has goals that its tactic doesn't prove |
| S1: 2,591-octet ML-DSA-87 key accepted (decode key_ok) | `//decode:pki_decode` | caught-by-proof | [S1-2-591-octet-ML-DSA-87-key-accepted-de…](plants/S1-2-591-octet-ML-DSA-87-key-accepted-decode-key-ok.txt) | key_ok has goals that its tactic doesn't prove |
| S1 twin: the OID end rule, the old wrong rule put back (spec Decode.antt) | `//spec:pki_spec` | caught-by-proof | [S1-twin-the-OID-end-rule-the-old-wrong-r…](plants/S1-twin-the-OID-end-rule-the-old-wrong-rule-put-back-spec-Decode-antt.txt) | prove a part of the goal as a lemma of its own, with fewer hypotheses in reach; name the hypotheses that th… |
| S1 Mandatory B twin: SAN compared as a prefix (Path.antt name_ok_for) | `//spec:pki_spec` | caught-by-proof | [S1-Mandatory-B-twin-SAN-compared-as-a-pr…](plants/S1-Mandatory-B-twin-SAN-compared-as-a-prefix-Path-antt-name-ok-for.txt) | rw: no occurrence of the path's left endpoint in the goal. The path's other endpoint does occur in the goal… |
| S1: a full log after e0 reported as BadSignature, W0-D2-1 (validate code) | `//validate:pki_validate` | caught-by-proof | [S1-a-full-log-after-e0-reported-as-BadSi…](plants/S1-a-full-log-after-e0-reported-as-BadSignature-W0-D2-1-validate-code.txt) | computed as far as they go, the two types differ only where one has LogFull (expected) and the other has Ba… |
| S1 (W-time): the ok1 test flipped (validate_server) | `//validate:pki_validate` | caught-by-proof | [S1-W-time-the-ok1-test-flipped-validate-…](plants/S1-W-time-the-ok1-test-flipped-validate-server.txt) | module Rattle.pki_validate.crate.needs has no validate_server-returns-then-not-ok1-clause-signed-goal that … |
| S1 (W-time): the leaf's span verified at e0 (validate_server) | `//validate:pki_validate` | caught-by-proof | [S1-W-time-the-leaf-s-span-verified-at-e0…](plants/S1-W-time-the-leaf-s-span-verified-at-e0-validate-server.txt) | as printed, the two types first differ where one has between known.deref-leaf_der.result.now known.fields_o… |
| B-R2 f12: the peer cites e1 as its e0 entry, (n + 1, n + 1) | `//validate:pki_validate` | caught-by-proof | [B-R2-f12-the-peer-cites-e1-as-its-e0-ent…](plants/B-R2-f12-the-peer-cites-e1-as-its-e0-entry-n-1-n-1.txt) | as printed, the two sides first differ where one has known.len-n.result, known.len-n.result + 1 (left), rig… |
| B-R2: build_csr with the old length-only name check | `//pki:pki_api` | caught-by-proof | [B-R2-build-csr-with-the-old-length-only-…](plants/B-R2-build-csr-with-the-old-length-only-name-check.txt) | record Rattle.pki_api.crate.needs.build_csr-known-12 has no field canonical |
| B-R2: build_csr refusing after a successful signature | `//pki:pki_api` | caught-by-proof | [B-R2-build-csr-refusing-after-a-successf…](plants/B-R2-build-csr-refusing-after-a-successful-signature.txt) | record {in-Ok : record {field-0 : keys-Sig65-Value; is : Equal {𝓁} (result-Result-Value keys-Sig65-Value Si… |
| B-R2: issue_by_root reporting every signing error as LogFull | `//pki:pki_api` | caught-by-proof | [B-R2-issue-by-root-reporting-every-signi…](plants/B-R2-issue-by-root-reporting-every-signing-error-as-LogFull.txt) | issue_by_root has goals that its tactic doesn't prove |
| B-R2: prepare_root accepting any serial | `//x509:pki_x509` | caught-by-proof | [B-R2-prepare-root-accepting-any-serial](plants/B-R2-prepare-root-accepting-any-serial.txt) | record Rattle.pki_x509.crate.needs.issue-prepare_root-known-13 has no field if-value-ne1 |
| B-R2: prepare_leaf_tbs with a length-only name check | `//x509:pki_x509` | caught-by-proof | [B-R2-prepare-leaf-tbs-with-a-length-only…](plants/B-R2-prepare-leaf-tbs-with-a-length-only-name-check.txt) | record Rattle.pki_x509.crate.needs.issue-prepare_leaf_tbs-known-19 has no field canonical |
| B-R2: prepare_root not checking the run-id | `//x509:pki_x509` | caught-by-proof | [B-R2-prepare-root-not-checking-the-run-i…](plants/B-R2-prepare-root-not-checking-the-run-id.txt) | record Rattle.pki_x509.crate.needs.issue-prepare_root-known-12 has no field run_ok |
| B-R2: assemble storing a signature other than the one in the DER | `//pki:pki_api` | caught-by-proof | [B-R2-assemble-storing-a-signature-other-…](plants/B-R2-assemble-storing-a-signature-other-than-the-one-in-the-DER.txt) | assemble has goals that its tactic doesn't prove |
| B-R2 twin: the EKU bound of 8 put back (Decode.antt eku_ok) | `//spec:pki_spec` | caught-by-proof | [B-R2-twin-the-EKU-bound-of-8-put-back-De…](plants/B-R2-twin-the-EKU-bound-of-8-put-back-Decode-antt-eku-ok.txt) | as printed, the two types differ only where one has Some (with_eku 9) (expected), right after decode_tbs (e… |
| B-R2 twin: an empty issuer allowed (Decode.antt issuer_ok) | `//spec:pki_spec` | caught-by-proof | [B-R2-twin-an-empty-issuer-allowed-Decode…](plants/B-R2-twin-an-empty-issuer-allowed-Decode-antt-issuer-ok.txt) | on the face i = 0 this λ's body is not (same n NAME_EMPTY) && name_ok n, but the extension (path) type requ… |
| B-R2 twin: an extension failure classified as Malformed (Path.antt decoded_check) | `//spec:pki_spec` | caught-by-proof | [B-R2-twin-an-extension-failure-classifie…](plants/B-R2-twin-an-extension-failure-classified-as-Malformed-Path-antt-decoded-check.txt) | computed as far as they go, the two types differ only where one has 1 (expected) and the other has 3 (found) |
| B-R2 code: an extension failure classified as Malformed (decode kinds) | `//decode:pki_decode` | caught-by-proof | [B-R2-code-an-extension-failure-classifie…](plants/B-R2-code-an-extension-failure-classified-as-Malformed-decode-kinds.txt) | kinds has goals that its tactic doesn't prove |
| B-R2: an empty anchor subject accepted (validate anchor_from_root) | `//validate:pki_validate` | caught-by-proof | [B-R2-an-empty-anchor-subject-accepted-va…](plants/B-R2-an-empty-anchor-subject-accepted-validate-anchor-from-root.txt) | anchor_from_root has goals that its tactic doesn't prove |
| B-R3 f5 Mandatory B twin: the TBS contents lose their first octet in env_first | `//spec:pki_spec` | caught-by-proof | [B-R3-f5-Mandatory-B-twin-the-TBS-content…](plants/B-R3-f5-Mandatory-B-twin-the-TBS-contents-lose-their-first-octet-in-env-first.txt) | prove a part of the goal as a lemma of its own, with fewer hypotheses in reach; name the hypotheses that th… |
| B-R3: issue_by_root no longer compares the issuer key | `//pki:pki_api` | caught-by-proof | [B-R3-issue-by-root-no-longer-compares-th…](plants/B-R3-issue-by-root-no-longer-compares-the-issuer-key.txt) | issue_by_root has goals that its tactic doesn't prove |
| B-R3: issue_by_intermediate accepts any role | `//pki:pki_api` | caught-by-proof | [B-R3-issue-by-intermediate-accepts-any-r…](plants/B-R3-issue-by-intermediate-accepts-any-role.txt) | issue_by_intermediate has goals that its tactic doesn't prove |
| B-R3: prepare_intermediate records its own key as issuer key | `//x509:pki_x509` | INCONCLUSIVE (exit 1) | [B-R3-prepare-intermediate-records-its-ow…](plants/B-R3-prepare-intermediate-records-its-own-key-as-issuer-key.txt) | record Rattle.pki_x509.crate.needs.issue-prepare_intermediate-known-21 has no field public |
| B-R3: root_info stores an all-zero key | `//x509:pki_x509` | caught-by-proof | [B-R3-root-info-stores-an-all-zero-key](plants/B-R3-root-info-stores-an-all-zero-key.txt) | as printed, the two types first differ where one has known.args.key.now (expected), right after ski, and th… |
| B-R3 twin: refused_kind d = cond (exts_absent d) 3 1 | `//spec:pki_spec` | caught-by-proof | [B-R3-twin-refused-kind-d-cond-exts-absen…](plants/B-R3-twin-refused-kind-d-cond-exts-absent-d-3-1.txt) | expected type 1 ≤ refused_kind d, but this has type 1 ≤ cond (alg_unsupported d) 2 (cond {A = ℕ} (exts_abse… |
| B-R3 twin: refused_kind d = cond (alg_unsupported d) 2 1 | `//spec:pki_spec` | caught-by-proof | [B-R3-twin-refused-kind-d-cond-alg-unsupp…](plants/B-R3-twin-refused-kind-d-cond-alg-unsupported-d-2-1.txt) | expected type 1 ≤ refused_kind d, but this has type 1 ≤ cond (alg_unsupported d) 2 (cond {A = ℕ} (exts_abse… |
| B-R3 twin: wf_core m = wf_base m | `//spec:pki_spec` | caught-by-proof | [B-R3-twin-wf-core-m-wf-base-m](plants/B-R3-twin-wf-core-m-wf-base-m.txt) | expected type wf_core m ≡ true, but this has type wf_base m && ext_oids_ok m.exts ≡ true |
| B-R3 twin: path_check min -> max (Path.antt) | `//spec:pki_spec` | caught-by-proof | [B-R3-twin-path-check-min-max-Path-antt](plants/B-R3-twin-path-check-min-max-Path-antt.txt) | expected type path_check a leaf int e now ≡ Some 1 ↔ decode_cert_core leaf ≡ None × refused_kind leaf ≡ 1 ⊎… |
| B-R3 twin: models_check WrongAnchor Some 5 -> Some 1 (Path.antt) | `//spec:pki_spec` | caught-by-proof | [B-R3-twin-models-check-WrongAnchor-Some-…](plants/B-R3-twin-models-check-WrongAnchor-Some-5-Some-1-Path-antt.txt) | list a lemma about the terms that it did not look into; list the hypothesis that the call needs, or take on… |
| B-R3 code: wf_core_fields without ext_oids_ok (decode) | `//decode:pki_decode` | caught-by-proof | [B-R3-code-wf-core-fields-without-ext-oid…](plants/B-R3-code-wf-core-fields-without-ext-oids-ok-decode.txt) | wf_core_fields has goals that its tactic doesn't prove |
| B-R3 code: refused_kind returns 1 for an unsupported algorithm (decode) | `//decode:pki_decode` | caught-by-proof | [B-R3-code-refused-kind-returns-1-for-an-…](plants/B-R3-code-refused-kind-returns-1-for-an-unsupported-algorithm-decode.txt) | refused_kind has goals that its tactic doesn't prove |
| B-R3 code: anchor_of stores the subject as SPKI (validate) | `//validate:pki_validate` | caught-by-proof | [B-R3-code-anchor-of-stores-the-subject-a…](plants/B-R3-code-anchor-of-stores-the-subject-as-SPKI-validate.txt) | anchor_of has goals that its tactic doesn't prove |
| B-R3 code: validate_server hashes anchor.subject (validate) | `//validate:pki_validate` | caught-by-proof | [B-R3-code-validate-server-hashes-anchor-…](plants/B-R3-code-validate-server-hashes-anchor-subject-validate.txt) | expected type known.fields_of-anchor.subject ≡ ?4 this_target known two sn, but this has type known.fields_… |
| B-CR9: signature() returns the DER | `//pki:pki_api` | caught-by-proof | [B-CR9-signature-returns-the-DER](plants/B-CR9-signature-returns-the-DER.txt) | impl-IssuedCertificate-signature has goals that its tactic doesn't prove |
| B-R4 binding: issue_by_intermediate signs on a mismatch and returns the signing error | `//pki:pki_api` | caught-by-proof | [B-R4-binding-issue-by-intermediate-signs…](plants/B-R4-binding-issue-by-intermediate-signs-on-a-mismatch-and-returns-the-signing-error.txt) | issue_by_intermediate has goals that its tactic doesn't prove |
| B-R4 binding: issue_by_root signs on a mismatch and returns the signing error | `//pki:pki_api` | caught-by-proof | [B-R4-binding-issue-by-root-signs-on-a-mi…](plants/B-R4-binding-issue-by-root-signs-on-a-mismatch-and-returns-the-signing-error.txt) | issue_by_root has goals that its tactic doesn't prove |
| Mandatory B: CSR CA extension accepted (re-encoding check dropped in decode_cri) | `//csr:pki_csr` | caught-by-proof | [Mandatory-B-CSR-CA-extension-accepted-re…](plants/Mandatory-B-CSR-CA-extension-accepted-re-encoding-check-dropped-in-decode-cri.txt) | decode_cri has goals that its tactic doesn't prove |
| Mandatory B: SAN compared as a prefix of the expected name | `//decode:pki_decode` | caught-by-proof | [Mandatory-B-SAN-compared-as-a-prefix-of-…](plants/Mandatory-B-SAN-compared-as-a-prefix-of-the-expected-name.txt) | list a hypothesis at its arguments, write the step by hand, or call grind — grind_qf finds no proof, but th… |
| Mandatory B: non-minimal length 0x81 0x7f accepted by the reader | `//der:pki_der` | caught-by-proof | [Mandatory-B-non-minimal-length-0x81-0x7f…](plants/Mandatory-B-non-minimal-length-0x81-0x7f-accepted-by-the-reader.txt) | read_len_at has goals that its tactic doesn't prove |
| Mandatory B: non-minimal length accepted in the twin read_len1 | `//der:pki_der` | caught-by-proof | [Mandatory-B-non-minimal-length-accepted-…](plants/Mandatory-B-non-minimal-length-accepted-in-the-twin-read-len1.txt) | computed as far as they go, the two types differ only where one has 128 (expected) and the other has 127 (f… |
| Mandatory B: signed span end + 1 | `//span:pki_span` | caught-by-proof | [Mandatory-B-signed-span-end-1](plants/Mandatory-B-signed-span-end-1.txt) | as printed, the two sides differ only where one has way.in-Some.field-0.2 - known.args.at (left), right aft… |
| Mandatory B: signed span start + 1 | `//span:pki_span` | caught-by-proof | [Mandatory-B-signed-span-start-1](plants/Mandatory-B-signed-span-start-1.txt) | as printed, the two types first differ where one has lift_split known.args.der.now (option-Option-make-Some… |
| Mandatory B twin: CSR CA extension accepted (twin re-encoding check dropped) | `//spec:pki_spec` | caught-by-proof | [Mandatory-B-twin-CSR-CA-extension-accept…](plants/Mandatory-B-twin-CSR-CA-extension-accepted-twin-re-encoding-check-dropped.txt) | as printed, the two types differ only where one has eqb (length (obind-some (fields_of c) (λ x. cond {A = O… |
| Mandatory B twin: Framed Ok without the anchor-signature entry e0 | `//validate:pki_validate` | caught-by-proof | [Mandatory-B-twin-Framed-Ok-without-the-a…](plants/Mandatory-B-twin-Framed-Ok-without-the-anchor-signature-entry-e0.txt) | expected type new ≡ old ++ e0 a c true ∷ e1 c true ∷ [], but this has type new ≡ old ++ e1 c true ∷ [] |
| Mandatory crypto consumer: assemble cites index 0 (an entry from before the operation) | `//pki:pki_api` | caught-by-proof | [Mandatory-crypto-consumer-assemble-cites…](plants/Mandatory-crypto-consumer-assemble-cites-index-0-an-entry-from-before-the-operation.txt) | as printed, the two types first differ where one has 0 (expected), right after … ; message = known.args.p.0… |
| Mandatory crypto consumer: e1 under a different key (the anchor key) | `//validate:pki_validate` | caught-by-proof | [Mandatory-crypto-consumer-e1-under-a-dif…](plants/Mandatory-crypto-consumer-e1-under-a-different-key-the-anchor-key.txt) | as printed, the two types differ only where one has entry Verify CertIssue known.fields_of-anchor.key (tbs … |
| Mandatory crypto consumer: an entry from before the operation (the peer cites index 0) | `//validate:pki_validate` | caught-by-proof | [Mandatory-crypto-consumer-an-entry-from-…](plants/Mandatory-crypto-consumer-an-entry-from-before-the-operation-the-peer-cites-index-0.txt) | as printed, the two sides first differ where one has known.len-n.result, known.len-n.result + 1 (left), rig… |
| Mandatory crypto consumer: the CSR signed over the CRI without its first octet | `//pki:pki_api` | caught-by-proof | [Mandatory-crypto-consumer-the-CSR-signed…](plants/Mandatory-crypto-consumer-the-CSR-signed-over-the-CRI-without-its-first-octet.txt) | list the missing equation with its arguments, or rewrite by rw or simp; list the hypothesis that the call n… |
| Mandatory crypto consumer: the leaf signed over the TBS without its first octet | `//pki:pki_api` | caught-by-proof | [Mandatory-crypto-consumer-the-leaf-signe…](plants/Mandatory-crypto-consumer-the-leaf-signed-over-the-TBS-without-its-first-octet.txt) | rw: no occurrence of the path's left endpoint in the goal. The path's other endpoint does occur in the goal… |
| Mandatory crypto consumer twin: Framed Ok with a failed e1 | `//validate:pki_validate` | caught-by-proof | [Mandatory-crypto-consumer-twin-Framed-Ok…](plants/Mandatory-crypto-consumer-twin-Framed-Ok-with-a-failed-e1.txt) | expected type new ≡ old ++ e0 a c true ∷ e1 c true ∷ [], but this has type new ≡ old ++ e0 a c true ∷ e1 c … |
| Mandatory crypto consumer: verify_csr accepts without its ok entry | `//csr:pki_csr` | caught-by-proof | [Mandatory-crypto-consumer-verify-csr-acc…](plants/Mandatory-crypto-consumer-verify-csr-accepts-without-its-ok-entry.txt) | record {in-Ok : record {field-0 : TupleOf (cons ℕ (cons ℕ (cons ℕ (cons ℕ (nil {A = Type 0}))))); is : Equa… |
| Mandatory crypto consumer: verify_csr's entry over a different message (CRI span a + 1) | `//csr:pki_csr` | caught-by-proof | [Mandatory-crypto-consumer-verify-csr-s-e…](plants/Mandatory-crypto-consumer-verify-csr-s-entry-over-a-different-message-CRI-span-a-1.txt) | as printed, the two types first differ where one has (way.in-Ok.field-0.0 + 1) (expected), right after take… |
| check_enrolled ignores the key (name-stable: compares the key with itself) | `//validate:pki_validate` | caught-by-proof | [check-enrolled-ignores-the-key-name-stab…](plants/check-enrolled-ignores-the-key-name-stable-compares-the-key-with-itself.txt) | computed as far as they go, the two types differ only where one has known.to_bytes-e.result (expected) and … |
| twin: a full log after e0 framed as BadSignature (W0-D2-1) | `//validate:pki_validate` | caught-by-proof | [twin-a-full-log-after-e0-framed-as-BadSi…](plants/twin-a-full-log-after-e0-framed-as-BadSignature-W0-D2-1.txt) | computed as far as they go, the two types differ only where one has BadSignature (expected) and the other h… |

## Session-1 history

| Bug | Where | Caught by |
|---|---|---|
| **Mandatory (B)** signed span off by one: span start + 1 | `span/src/lib.rt` `split_core` | proof |
| **Mandatory (B)** signed span off by one: span end + 1 | `span/src/lib.rt` `first_at` | proof (`value`, `place`) |
| signature accepted with a non-zero unused-bits octet | `span/src/lib.rt` | proof |
| trailing octets after the outer SEQUENCE accepted | `span/src/lib.rt` | proof |
| **Mandatory (B)** non-minimal long-form length accepted (`0x81 0x7f`) | `der/src/lib.rt` reader | proof |
| **Mandatory (B)** non-minimal length accepted, twin | `der/specs/Der.antt` `read_len1` | twin exactness lemma and KAT `read_len [129, 5] ≡ None` |
| wrong high-tag test (30 for 31); 0x83 read as 0x82; `x == 1` for `x == 0` on 0x82; contents filling the buffer refused | `der/src/lib.rt` | proof |
| pad octet pushed as 1; `n < 255` in `push_len` | `der/src/lib.rt` writer | proof |
| day + 1 in `civil`; a false month bound; `Some(t + 1)`; field-range check dropped | `time/src/lib.rt` | proof |
| trailing `-` accepted; `xn--` accepted; 64 for 63; leading `-` read as trailing | `dns/src/lib.rt` | proof |
| the same three in the twin | `dns/specs/Dns.antt` | KATs |
| leaf extension order swapped (EKU before KU) | `x509/src/lib.rt` `leaf_exts` | proof |
| root SKI over the wrong octets | `x509/src/lib.rt` `root_exts` | proof |
| 2050 admission guard off by one second | `x509/src/issue.rt` `prepare_root` | proof |
| serial counter not advanced | `x509/src/issue.rt` `take` | proof |
| leaf prepared from another issuer's serial token | `x509/src/issue.rt` `prepare_leaf_tbs` | proof |
| leaf basicConstraints written as cA TRUE | `x509/src/lib.rt` `leaf_exts` | proof |
| leaf notBefore `now − 59` | `x509/src/lib.rt` `leaf_tbs` | proof |
| **Mandatory (crypto consumer)** an entry from before the operation: `assemble` cites index 0 | `pki/src/lib.rt` `issue_by_root` | proof (assemble's `requires`) |
| **Mandatory (crypto consumer)** an entry for a different message: the leaf signed over the TBS without its first octet | `pki/src/lib.rt` `issue_by_intermediate` | proof |
| **Mandatory (crypto consumer)** an entry for a different message: the CSR signed over a CRI off by one | `pki/src/lib.rt` `build_csr` | proof |
| the entry after the signing one cited (index + 1) | `pki/src/lib.rt` `issue_by_root` | proof |
| `check_enrolled` ignores the key | `validate/src/lib.rt` (`check_enrolled`, line 327; corrected after B-R4 finding 13) | proof |
| B-CR9 `IssuedCertificate::signature` returns the DER instead of the signature | `pki/src/lib.rt` | proof (`returns`, `assembled`) |

| **Mandatory (B)** a CSR CA extension accepted (re-encoding compared by length only) | `csr/src/lib.rt` `decode_cri` | proof |
| name compared as a prefix | `csr/src/lib.rt` `check_csr` | proof |
| prohibited key not refused | `csr/src/lib.rt` `check_csr` | proof |
| CRI span off by one (`b + 1`) | `csr/src/lib.rt` `check_csr` | proof |
| **Mandatory (crypto consumer)** `verify_csr` accepts without its `ok` entry (`true` for the check) | `csr/src/lib.rt` | proof (`room`) |
| **Mandatory (crypto consumer)** the Verify entry over a different message (CRI span `a + 1`) | `csr/src/lib.rt` | proof (`room`) |
| `BadSignature` reported as `LogFull` | `csr/src/lib.rt` | proof (`room`) |
| `bootstrap_prepare` returns a fresh ACME counter (serial 1 reused) | `x509/src/issue.rt` | proof (`ok`) |
| the bootstrap leaf's serial taken from the root's counter | `x509/src/issue.rt` | proof (`WrongIssuer` path) |
| bootstrap validity bound off by one | `x509/src/issue.rt` | proof (`refused`, `validity`) |
| an extra root serial taken (the intermediate would get 3); root and intermediate serials swapped | `x509/src/issue.rt` | the linearity checker (a `SerialAlloc` cannot be dropped), not the contract |
| `prepare_leaf` with a key other than the CSR's | `pki/src/leaf.rt` | proof (`ok`, `no_ca`) |
| `prepare_leaf` with a fixed name instead of the CSR's | `pki/src/leaf.rt` | proof (`ok`, `no_ca`); a substitution of the order's name would pass, being the same value by `verify_csr` |
| a wrong `refl` claim in the DNS agreement file | `dns/lemmas/Shared.antt` | proof (control) |

| redundant serial `00` accepted | `decode/src/lib.rt` | proof |
| explicit `critical FALSE` accepted | `decode/src/lib.rt` | proof |
| duplicate extension accepted | `decode/src/lib.rt` | proof |
| unknown OID accepted | `decode/src/lib.rt` | proof |
| 2,591-octet ML-DSA-87 key accepted | `decode/src/lib.rt` | proof |
| twin: the OID end rule (found by the decoder KATs, then fixed) | `spec/specs/Decode.antt` | KATs (`spec/lemmas/DecodeKats.antt`) |

| **Mandatory (B)** SAN compared as a prefix of `expected` | `decode/src/lib.rt` `check_name` | proof. (The test `tests/validate.py` "a prefix of the name" is the other direction, `expected` a prefix of the SAN; both directions are refused by the exact comparison.) |
| **Mandatory (B)** SAN compared as a prefix, in the twin | `spec/specs/Path.antt` `name_ok_for` | proof (the code no longer equals the twin; the round-trip proof's rewrite also breaks) |
| **Mandatory (B)** the intermediate's signature under the anchor key skipped | `validate/src/lib.rt` | proof (`signed`: Ok requires `[e0 true, e1 true]`; the hand answers no longer apply) |
| **Mandatory (crypto consumer)** accepts without its `ok` entry (the leaf's check ignored) | `validate/src/lib.rt` | proof (`signed`) |
| **Mandatory (crypto consumer)** an entry under a different key (e1 under the anchor key) | `validate/src/lib.rt` | proof |
| **Mandatory (crypto consumer)** an entry from before the operation (the peer cites index 0) | `validate/src/lib.rt` | proof |
| a full log after e0 reported as `BadSignature` (W0-D2-1) | `validate/src/lib.rt` | proof |
| (W-time) the ok1 test flipped; the leaf's span verified at e0 | `validate/src/lib.rt` | proof |

## Twin plants and the writers

A twin-only edit to the writers' twin is caught by the writers' proofs (code and twin disagree).
The OpenSSL encoder differential (`tests/offline_chain.py`) compares emitted bytes, so it checks the
executable, independently of the twin, but cannot see a twin-only edit (corrected after B-R3).

## Re-plants after the conformance review (B-R2 finding 12)

`tools/plant.sh` now classifies each outcome (caught-by-proof, caught-by-checker, NOT-CAUGHT,
INCONCLUSIVE) from the diagnostic itself; a timeout or infrastructure failure is never counted.

| Bug (replacement) | Intended effect | Where | Outcome |
|---|---|---|---|
| `same_bytes(&e, c)` → `same_bytes(&e, c) \|\| true` in `decode_cri` | the re-encoding check gone: any CRI whose lenient read yields a key and a name is accepted, including one that also requests basicConstraints cA TRUE | `csr/src/lib.rt` | caught-by-proof (`decode_cri`'s ensures) |
| `entries: (n, n + 1)` → `(n + 1, n + 1)` | the peer cites e1 as its e0 entry: a different message and key | `validate/src/lib.rt` | caught-by-proof |

**What cannot be planted in B's code.** "An entry from another operation's log": every B
function receives exactly one `&mut CryptoLog` (or `&CryptoLog`) and never makes or holds another;
no B code can name a second log. Operation-level freshness (the log's recorded id) is the
caller's, and is the I1 demonstrator's refusal table (rattle-http `shared/`). The index-0 plants
above stand for "an entry from before the operation" within the same log.

## Plants of the review round (B-R2)

| Bug | Where | Outcome |
|---|---|---|
| `build_csr` with the old length-only name check | `pki/src/lib.rt` | caught by proof (`named`) |
| `build_csr` refusing after a successful signature | `pki/src/lib.rt` | caught by proof (`name`) |
| `issue_by_root` reporting every signing error as `LogFull` | `pki/src/lib.rt` | caught by proof (`full`, `kept`) |
| `prepare_root` accepting any serial; `prepare_leaf_tbs` with a length-only name check; `prepare_root` not checking the run-id | `x509/src/issue.rt` | caught by proof |
| `assemble` storing a signature other than the one in the DER | `pki/src/lib.rt` | caught by proof (invariant) |
| the EKU bound of 8 put back | twin `Decode.antt` | caught by the KAT `accepts-eku-9` |
| an empty issuer allowed | twin `Decode.antt` | caught by `issuer-of` and the KAT `refuses-issuer-empty` |
| an extension failure classified as `Malformed` | twin `decoded_check`; code `kinds` | caught by `path_check-extensions`; by proof |
| `check_enrolled` ignoring the key | `validate/src/lib.rt` | caught by proof |
| an empty anchor subject accepted | `validate/src/lib.rt` `anchor_from_root` | caught by proof |

## Twin plants (B-R3 finding 5)

Each twin plant was made in this checkout with no other build reading it, by `tools/plant.sh`,
and reverted from git. A twin plant is caught when the implementation's proof against the twin
fails (the code no longer equals the twin) or a twin lemma or KAT fails.

| Bug (twin) | Where | Outcome |
|---|---|---|
| **Mandatory (B)** signed span off by one: the TBS contents lose their first octet in `env_first` | `spec/specs/Envelope.antt` | caught-by-proof (`pki_span` against the twin; the envelope lemmas) |
| **Mandatory (B)** a CSR CA extension accepted: `decode_cri`'s re-encoding check dropped | `spec/specs/Csr.antt` | caught-by-proof (`decode_cri-exact`, `pki_csr`) |
| **Mandatory (B)** the anchor signature skipped: `Framed`'s Ok case without e0 | `validate/specs/Lib.antt` | caught-by-proof (`validate_server`) |
| **Mandatory (crypto consumer)** a decision without its ok entry: `Framed`'s Ok case with e1 false | `validate/specs/Lib.antt` | caught-by-proof |
| a full log after e0 framed as `BadSignature` | `validate/specs/Lib.antt` | caught-by-proof |

## Plants of the B-R3 round

| Bug | Intended effect | Where | Outcome |
|---|---|---|---|
| `issue_by_root` no longer compares the issuer key | sign a preparation made under another key | `pki/src/lib.rt` | caught by proof (`binds`) |
| `issue_by_intermediate` accepts any role | the intermediate key signs a root or intermediate TBS | `pki/src/lib.rt` | caught by proof |
| `prepare_intermediate` records its own key as issuer key | the AKI no longer identifies the recorded issuer key | `x509/src/issue.rt` | caught by proof (hand proofs no longer apply; the claim is false) |
| `root_info` stores an all-zero key | `key_id` no longer the identifier of `public` | `x509/src/issue.rt` | caught by proof (`returns`, invariant) |
| twin `refused_kind d = cond (exts_absent d) 3 1` | an unsupported algorithm becomes Malformed | `spec/specs/Decode.antt` | caught by proof (KATs `kind-ml-dsa-44`, `kind-ecdsa`) |
| twin `refused_kind d = cond (alg_unsupported d) 2 1` | an absent extensions field becomes Malformed | `spec/specs/Decode.antt` | caught by proof (KATs `kind-no-extensions`, `path-alg-before-extensions`) |
| twin `wf_core m = wf_base m` | a malformed extension OID reaches Extensions | `spec/specs/Decode.antt` | caught by proof (`accept-core-of`, `accept-strict-of`) |
| twin path `min` → `max` | Extensions before Algorithm | `spec/specs/Path.antt` | caught by proof (KATs `path-alg-before-extensions`, `path-malformed-first`) |
| twin `models_check` WrongAnchor `Some 5` → `Some 1` | a decoded check returns Malformed | `spec/specs/Path.antt` | caught by proof (`decoded_check-not-1`) |
| code `wf_core_fields` without `ext_oids_ok` | malformed OIDs accepted by the core decoder | `decode/src/lib.rt` | caught by proof |
| code `refused_kind` returns 1 for an unsupported algorithm | wrong refusal kind | `decode/src/lib.rt` | caught by proof |
| code `anchor_of` stores the subject as SPKI | anchor SPKI no longer the key's | `validate/src/lib.rt` | caught by proof (`TrustAnchor` invariant) |
| code `validate_server` hashes `anchor.subject` | wrong anchor fingerprint in `peer_ok` | `validate/src/lib.rt` | caught by proof (`peer_ok`, `PeerOk`) |

## B-R4: reproducible records

Made on 20 Dec, 22:56–23:22 UTC, by `tools/plant.sh` in a disposable worktree
at `1b15d58`, which no other build read. Each row's file holds the exact
diff and the trial's diagnostic. **Counts: 27 records. 21 were caught by proof, and 5 were
inconclusive (never counted as caught). One control was NOT-CAUGHT, as intended.**

- **The binding plants** (B-R4 finding 1) remove the `Binding` refusal: they sign on a mismatch
  and return the wrapper's error, or panic on success. The open goals are exactly the new
  `mismatch` and `signing_bound` clauses. **The control** applies the same plant to
  `ef67e27`'s contracts, and its trial passes: that is the gap the finding names, now closed.
- **Five inconclusive.** "The intermediate's signature under the anchor key skipped",
  "validate_server accepts without the leaf's ok entry", their name-stable variants (the call
  kept, its result or'ed with `true`), and the first "check_enrolled ignores the key" patch.
  Each breaks a hand proof's reference to a named fact (`verify_tbs-ok0`, `if-not-ok1`,
  `after-if-same`) before the intended goal is reached. They do **not** demonstrate the property
  in code, and are not counted as caught. The same properties are demonstrated in the twin:
  "Framed Ok without the anchor-signature entry e0" and "Framed Ok with a failed e1" are both
  caught by proof. A name-stable "check_enrolled ignores the key" (the key compared with itself)
  is caught by proof.
- **Not re-run in this round:** the session-1 rows that are not mandatory (above). They remained
  prose history until the roadmap round, which re-ran every row (the first section).
- **Superseded in the roadmap round:** the five inconclusive plants have name-stable versions,
  caught by proof (`R5 …` rows of the first section).

| Plant | Trial | Verdict | Record (exact diff, diagnostic) | First refusal line |
|---|---|---|---|---|
| B-CR9: signature() returns the DER | `//pki:pki_api.dev` | caught-by-proof | `docs/plants/B-CR9-signature-returns-the-DER.txt` | error: `impl-IssuedCertificate-signature` has goals that its tactic doesn't prove |
| B-R4 binding: issue_by_intermediate signs on a mismatch and returns the signing error | `//pki:pki_api.dev` | caught-by-proof | `docs/plants/B-R4-binding-issue-by-intermediate-signs-on-a-mismatch-and-r.txt` | error: `issue_by_intermediate` has goals that its tactic doesn't prove |
| B-R4 binding: issue_by_root signs on a mismatch and returns the signing error | `//pki:pki_api.dev` | caught-by-proof | `docs/plants/B-R4-binding-issue-by-root-signs-on-a-mismatch-and-returns-t.txt` | error: `issue_by_root` has goals that its tactic doesn't prove |
| B-R4 control: the same issue_by_root plant against the old contracts (ef67e27 pki/src/lib.rt) | `//pki:pki_api.dev` | NOT-CAUGHT | `docs/plants/B-R4-control-the-same-issue-by-root-plant-against-the-old-co.txt` |  |
| Mandatory B: CSR CA extension accepted (re-encoding check dropped in decode_cri) | `//csr:pki_csr.dev` | caught-by-proof | `docs/plants/Mandatory-B-CSR-CA-extension-accepted-re-encoding-check-drop.txt` | error: `decode_cri` has goals that its tactic doesn't prove |
| Mandatory B: SAN compared as a prefix of the expected name | `//decode:pki_decode.dev` | caught-by-proof | `docs/plants/Mandatory-B-SAN-compared-as-a-prefix-of-the-expected-name.txt` | error: list a hypothesis at its arguments, write the step by hand, or call `grind` — `grind_qf` finds no proof, but the goal may hold |
| Mandatory B (name-stable): the anchor signature's verdict ignored (e0 recorded, its result skipped) | `//validate:pki_validate.dev` | INCONCLUSIVE (exit 1) | `docs/plants/Mandatory-B-name-stable-the-anchor-signature-s-verdict-ignor.txt` | error: record `Rattle.pki_validate.crate.needs.validate_server-known-23` has no field `verify_tbs-ok0` (an operator that touches a label is read as a  |
| Mandatory B: non-minimal length 0x81 0x7f accepted by the reader | `//der:pki_der.dev` | caught-by-proof | `docs/plants/Mandatory-B-non-minimal-length-0x81-0x7f-accepted-by-the-rea.txt` | error: `read_len_at` has goals that its tactic doesn't prove |
| Mandatory B: non-minimal length accepted in the twin read_len1 | `//der:pki_der.dev` | caught-by-proof | `docs/plants/Mandatory-B-non-minimal-length-accepted-in-the-twin-read-len.txt` | error: computed as far as they go, the two types differ only where one has `128` (expected) and the other has `127` (found) |
| Mandatory B: signed span end + 1 | `//span:pki_span.dev` | caught-by-proof | `docs/plants/Mandatory-B-signed-span-end-1.txt` | error: as printed, the two sides differ only where one has `way.in-Some.field-0.2 - known.args.at` (left), right after `(take (`, and the other has `w |
| Mandatory B: signed span start + 1 | `//span:pki_span.dev` | caught-by-proof | `docs/plants/Mandatory-B-signed-span-start-1.txt` | error: as printed, the two types first differ where one has `lift_split known.args.der.now (option-Option-make-Some {𝓁} (TupleOf (cons ℕ (cons ℕ (cons |
| Mandatory B: the intermediate's signature under the anchor key skipped | `//validate:pki_validate.dev` | INCONCLUSIVE (exit 1) | `docs/plants/Mandatory-B-the-intermediate-s-signature-under-the-anchor-ke.txt` | error: record `Rattle.pki_validate.crate.needs.validate_server-known-17` has no field `verify_tbs-ok0` |
| Mandatory B twin: CSR CA extension accepted (twin re-encoding check dropped) | `//spec:pki_spec.dev` | caught-by-proof | `docs/plants/Mandatory-B-twin-CSR-CA-extension-accepted-twin-re-encoding.txt` | error: as printed, the two types differ only where one has `eqb (length (obind-some (fields_of c) (λ x. cond {A = Option (List ℕ × Bool × List ℕ)} (eq |
| Mandatory B twin: Framed Ok without the anchor-signature entry e0 | `//validate:pki_validate.dev` | caught-by-proof | `docs/plants/Mandatory-B-twin-Framed-Ok-without-the-anchor-signature-entr.txt` | error: as printed, the two types differ only where one has `e1 known.args.chain.now true ∷ []` (expected), right after `known.args.log.new.entries ≡ k |
| Mandatory crypto consumer: assemble cites index 0 (an entry from before the operation) | `//pki:pki_api.dev` | caught-by-proof | `docs/plants/Mandatory-crypto-consumer-assemble-cites-index-0-an-entry-fr.txt` | error: as printed, the two types first differ where one has `0` (expected), right after `… ; message = known.args.p.0; signature = known.in-Ok.field-0 |
| Mandatory crypto consumer: e1 under a different key (the anchor key) | `//validate:pki_validate.dev` | caught-by-proof | `docs/plants/Mandatory-crypto-consumer-e1-under-a-different-key-the-ancho.txt` | error: as printed, the two types differ only where one has `entry Verify CertIssue known.fields_of-anchor.key (tbs known.index-4.result.now) known.sig |
| Mandatory crypto consumer (name-stable): validate_server accepts without the leaf's ok entry | `//validate:pki_validate.dev` | INCONCLUSIVE (exit 1) | `docs/plants/Mandatory-crypto-consumer-name-stable-validate-server-accept.txt` | error: record `Rattle.pki_validate.crate.needs.validate_server-known-36` has no field `verify_tbs-ok1` (did you mean `verify_tbs-ok0`?) (an operator t |
| Mandatory crypto consumer: an entry from before the operation (the peer cites index 0) | `//validate:pki_validate.dev` | caught-by-proof | `docs/plants/Mandatory-crypto-consumer-peer-cites-index-0-an-entry-from-before.txt` | error: as printed, the two sides first differ where one has `known.len-n.result, known.len-n.result + 1` (left), right after `(` |
| Mandatory crypto consumer: the CSR signed over the CRI without its first octet | `//pki:pki_api.dev` | caught-by-proof | `docs/plants/Mandatory-crypto-consumer-the-CSR-signed-over-the-CRI-withou.txt` | error: list the missing equation with its arguments, or rewrite by `rw` or `simp`; list the hypothesis that the call needs, or take `only` out |
| Mandatory crypto consumer: the leaf signed over the TBS without its first octet | `//pki:pki_api.dev` | caught-by-proof | `docs/plants/Mandatory-crypto-consumer-the-leaf-signed-over-the-TBS-witho.txt` | error: `rw`: no occurrence of the path's left endpoint in the goal. The path's other endpoint does occur in the goal: `← known.tbs.ensures.value` in t |
| Mandatory crypto consumer twin: Framed Ok with a failed e1 | `//validate:pki_validate.dev` | caught-by-proof | `docs/plants/Mandatory-crypto-consumer-twin-Framed-Ok-with-a-failed-e1.txt` | error: as printed, the two types differ only where one has `false` (expected), right after `… e0 known.args.anchor.now known.args.chain.now true ∷ e1  |
| Mandatory crypto consumer: validate_server accepts without the leaf's ok entry | `//validate:pki_validate.dev` | INCONCLUSIVE (exit 1) | `docs/plants/Mandatory-crypto-consumer-validate-server-accepts-without-th.txt` | error: record `Rattle.pki_validate.crate.needs.validate_server-known-38` has no field `if-not-ok1` (did you mean `if-not-ok0`?) |
| Mandatory crypto consumer: verify_csr accepts without its ok entry | `//csr:pki_csr.dev` | caught-by-proof | `docs/plants/Mandatory-crypto-consumer-verify-csr-accepts-without-its-ok.txt` | error: `record {in-Ok : record {field-0 : TupleOf (cons ℕ (cons ℕ (cons ℕ (cons ℕ (nil {A = Type 0}))))); is : Equal {𝓁} (result-Result-Value (TupleOf |
| Mandatory crypto consumer: verify_csr's entry over a different message (CRI span a + 1) | `//csr:pki_csr.dev` | caught-by-proof | `docs/plants/Mandatory-crypto-consumer-verify-csr-s-entry-over-a-differen.txt` | error: as printed, the two types first differ where one has `(way.in-Ok.field-0.0 + 1)` (expected), right after `take (way.in-Ok.field-0.1 -`, and the |
| check_enrolled ignores the key (name-stable: compares the key with itself) | `//validate:pki_validate.dev` | caught-by-proof | `docs/plants/check-enrolled-ignores-the-key-name-stable-compares-the-key.txt` | error: computed as far as they go, the two types differ only where one has `known.to_bytes-e.result` (expected) and the other has `known.to_bytes-k.re |
| check_enrolled ignores the key (validate/src/lib.rt) | `//validate:pki_validate.dev` | INCONCLUSIVE (exit 1) | `docs/plants/check-enrolled-ignores-the-key-validate-src-lib-rt.txt` | error: record `Rattle.pki_validate.crate.needs.check_enrolled-known-1` has no field `after-if-same` |
| twin: a full log after e0 framed as BadSignature (W0-D2-1) | `//validate:pki_validate.dev` | caught-by-proof | `docs/plants/twin-a-full-log-after-e0-framed-as-BadSignature-W0-D2-1.txt` | error: computed as far as they go, the two types differ only where one has `BadSignature` (expected) and the other has `LogFull` (found) |
