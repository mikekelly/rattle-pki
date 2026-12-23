# Reviews and acknowledgements

Dispositions below that cite "README" for a claims row, the "Open" table, "Preparation and
assembly as built" or "What is not claimed" refer to what is now [CLAIMS.md](CLAIMS.md): those
sections moved there unchanged when the README became a landing page.

## W0-D2-1 acknowledgement (20 Dec 2026)

**Change.** rattle-http `bf56157`, WORKSTREAMS.md "W0-D2-1" and the I2 addition before
INTERFACES.md I3: `validate_server` states its `CryptoLog` framing on every return path, errors
included; a full log is the distinct error `ValidationError::LogFull`; the `ValidationError` →
TLS alert mapping is agreed between B and D2 in rattle-tls `docs/PLAN-D2.md` §4.5.

**B acknowledges and adopts it.** It is folded into `docs/PLAN.md` revision 2, §5.3:

1. **Check order and framing.** `validate_server` makes every structural and predicate check
   first, with the log unchanged on every such refusal (`log.new ≡ log.old`). Only then does it
   verify, in this order: (e0) the intermediate's TBS span under the anchor key, (e1) the leaf's
   TBS span under the intermediate's key. On each return path the log is exactly:
   - structural refusal (`ChainShape`, `Malformed`, `Algorithm`, `Extensions`,
     `CaConstraints`, `WrongAnchor`, `Linkage`, `Expired`, `WrongName`): `old`;
   - `LogFull` before e0 (`length old ≥ LOG_LIMIT`): `old`;
   - `BadSignature` at e0: `old ++ [e0]` with `e0.ok ≡ false`;
   - `LogFull` before e1 (exactly one slot was left): `old ++ [e0]` with `e0.ok ≡ true`;
   - `BadSignature` at e1: `old ++ [e0, e1]`, `e0.ok ≡ true`, `e1.ok ≡ false`;
   - `Ok p`: `old ++ [e0, e1]`, both `ok`, `p.entries ≡ (length old, length old + 1)`.

   The log's `id` never changes. The structural kinds are checked in the order listed above, so
   the first failing kind in that order is the one returned. (Corrected 20 Dec after B-R2
   finding 9: revision 1 of this text listed `Malformed` before `ChainShape` and `Linkage`
   before `WrongAnchor`; the order above is the one built, `validate/src/lib.rt` and
   `spec/specs/Path.antt`. Both orders give the same alerts for single failures; the first
   failing kind decides, as PLAN-D2 §4.5 states.)
2. **`LogFull`** is its own kind and is never returned for a validation failure, nor a
   validation kind for a full log.
3. **The alert mapping.** B agrees PLAN-D2 §4.5's table **without change**: `Malformed`,
   `ChainShape`, `Algorithm`, `Linkage`, `BadSignature`, `WrongName` → `bad_certificate`;
   `Extensions`, `CaConstraints` → `unsupported_certificate`; `WrongAnchor` → `unknown_ca`;
   `Expired` (either certificate, before notBefore or after notAfter) → `certificate_expired`;
   `LogFull` → `internal_error`. B's kinds keep the meanings that table quotes. `WrongAnchor`
   is returned when the intermediate's issuer Name is not byte-equal to the anchor's subject; an
   intermediate that names the anchor but whose signature does not verify under the anchor key
   is `BadSignature` at e0. No change to WORKSTREAMS.md is proposed.

## B-R1: Astra 6.3 (high), plan review of revision 1

**Reviewed:** `rattle-pki@d97e058` (`docs/PLAN.md` revision 1) against rattle-http `8c65fc0`.
**Run:** the read-only `codex exec` command of CONVENTIONS.md. Astra changed nothing and
ran nothing. **Verdict:** "Revise before code": the encoder design is substantially correct and
decode-by-re-encoding is sound for this subset; findings 1–7 to be addressed in a revision 2.
**Disposition:** revision 2 of `docs/PLAN.md` (this commit).

| # | Kind | Finding | Disposition |
|---|---|---|---|
| 1 | blocking | Building exceeds B's Wave 1 authorization; writing `pki_api` before the gate is implementing against I1 | **Resolved by citation and fixed.** DECISIONS.md item 7 (`8c65fc0`, which the review did not cite) authorizes B to build from Wave 1. `pki_api` is not started, even uncompiled, before the gate (§1). |
| 2 | blocking | Re-encoding does not establish canonicality of opaque fields | **Fixed.** §4.3: re-encoding gives framing; explicit `WfTbs`/`WfCert` predicates per field (serial minimal positive, algorithm and key and signature sizes, ASCII CN names, parsed times, known OIDs only, distinct, an exact grammar per extension value incl. named-bit KU and base-128 EKU OIDs, BIT STRING unused bits). |
| 3 | blocking | Span and round-trip theorems too weak (offsets; envelope vs model theorem; size premises) | **Fixed.** §6.4 freezes offsets, tag-and-length inclusion, signature range, whole-input consumption, one projection, size premise; §4.3 separates envelope and model theorems with `WfTbs` covering every role model. |
| 4 | blocking | Returned PKI values underspecified | **Fixed.** §5.2–5.4 restate I2's result fields and equations verbatim, with additions. |
| 5 | blocking | Completeness and log contracts admit vacuous implementations; capacity case | **Fixed.** Executable completeness: exactly one (`verify_csr`) or exactly two (`validate_server`) appended entries, `Ok ↔` their `ok` bits, exact suffixes on every path, `LogFull` including the one-slot case, indices tied to `length old`, id preserved; `build_csr` ties the DER to its Sign entry. The 256-per-operation limit is now frozen (W0-D2-1). |
| 6 | blocking | Serial uniqueness needs issuer binding; `bootstrap` missing | **Fixed.** §5.1: tokens carry `IssuerId` and `prepare_*` requires the match; counters exist only inside `IssuerState`, created only by `bootstrap_prepare`; root 1, intermediate 2 from the root's counter, bootstrap leaf 1 then ACME from the intermediate's; exhaustion never wraps; the B/F decomposition of `bootstrap` is stated. |
| 7 | blocking | Fixed order and singleton EKU change frozen acceptance | **Fixed; requests withdrawn.** Validator uses set semantics and EKU membership (§4.5); the writer stays deterministic. |
| 8 | should-fix | Serial padding statement false | **Fixed** in §3 (`int_pos` was already right in the twin); editorial PROFILE.md request §13.4. |
| 9 | should-fix | SAN lengths and size derivation | **Fixed.** `SEQ(T(0x82, dns))`; Astra's derived sizes adopted as targets, to be measured and proved as bounds; CSR bound added. |
| 10 | should-fix | Time domain, 1950–1969, checked arithmetic, plant target | **Fixed.** `parse_utc` carries `t < T2050`; 1950–1969 refused (D-X3, §13.2); exhaustive `Ok ↔` conditions with checked arithmetic; the plant moved to the admission guard and the pivot. |
| 11 | should-fix | Validator input domain | **Fixed.** Non-empty intermediate subject, exact algorithm roles, raw SAN bytes kept, CSR SAN canonical as received, duplicates and other GeneralName types refused; ASCII-64-octet CN is D-X4. Fixtures added. |
| 12 | should-fix | Assembly, exhaustive preparation, whole leaf extension list, key separation obligations | **Fixed.** §5.1, §5.4; `KeyProhibited` fixtures for the own and another account's key; the A/F obligations are stated. |
| 13 | should-fix | External-signature checkpoint cannot close the first milestone | **Agreed.** M1 is the interim encoder checkpoint; the programme milestone is M3. |
| 14 | should-fix | OpenSSL recipe details | **Fixed** in §8 (`-subj /`, 32-octet seeds, deterministic fixture signing, leaf SKI `none`, `keyid:always`, isolated trust). |
| 15 | should-fix | Proof targets and plants; claims table rows | **Fixed.** §9 retargeted; I-R lemma added (§6.6); §10 has rows. |
| 16 | note | Constants check out | — |
| 17 | note | Interface requests | 13.1 kept for change control; 13.2 withdrawn as above; 13.3 kept local. |

## B-R2: Astra 6.3 (high), conformance review of `c518bec`

**Run:** read-only. Astra changed nothing and ran nothing; it confirmed the driver hash.
**Verdict:** "Revise before handoff": DER framing, signed spans, the encoder, structural CSR
verification and `validate_server`'s log framing are strong; 12 blocking and 7 should-fix
findings on missing semantic obligations, overstated claims and evidence gaps.

| # | Finding | Disposition |
|---|---|---|
| 1 | `build_csr` lacks `Accepts` and projections; accepts non-canonical names | **Fixed** (`72b24a9`): `Name` exactly for a non-canonical name, log unchanged; `built` gives `read_csr d ≡ Some (cri, t, k, true, dns)`, `accepts d`, `length d ≤ 5617`; lemma `Ir.csr-accepts`. |
| 2 | Round trip only for simultaneous issuance; premises not discharged; no full composition | **Fixed in part:** `chain-ok`, `path-ok`, `round-trip` now take independent preparation times for the intermediate and the leaf (`97d29fe`). The well-formedness premises remain explicit premises, each discharged by a producer's contract (`bootstrap_prepare`, `int_info`, run-id and DNS checks); a single theorem over the Rattle producers stays Open. |
| 3 | Result types lack durable semantic invariants | **Fixed:** `PreparedCertificate` (∃ well-formed m, tbs ≡ encode_tbs m), `VerifiedCsr` (read_csr der ≡ Some p, key and canonical name from p), `IssuedCertificate` (keeps the whole prepared certificate; der ≡ encode_cert tbs 87 sig), `ValidatedPeer` (`PeerOk`: its DERs pass the path check for its identity under an anchor and time, with peer_ok). |
| 4 | `check_enrolled` not bound to a `ValidatedPeer`; not called by the driver | **Fixed:** `pki_validate::check_enrolled(&ValidatedPeer, expected_der, &Public65)`; the byte-level one is deleted; the driver's `enrolled` command calls it after validation; tests for the matching pair, another DER with the same key, another key. |
| 5 | Issuer identity not bound to the signing key | **Proposed B-CR6** (rattle-http WORKSTREAMS.md): an explicit F obligation now, and B adds the issuer key to `IssuerInfo` with `k.public ≡ issuer.public` in `issue_by_*` next session. A mismatch is never accepted by `validate_server`. |
| 6 | Signing helpers lack error-path framing | **Fixed:** `full`, `kept`, `failed` in `build_csr`, `issue_by_root`, `issue_by_intermediate`; no refusal after a successful signing. |
| 7 | Preparation accepts inputs outside the role models' domain | **Fixed:** `RunId` refusal (lower-case hex), canonical DNS refusal at `prepare_leaf_tbs`, `prepare_root` takes only serial 1, every preparer `Ok → wf_tbs` of its model; a `RunId` type with an exact constructor (the preparers still take `&[u8; 16]` and refuse themselves). |
| 8 | EKU upper bound of 8 purposes | **Fixed:** any non-empty list of well-formed purposes; KATs for 8 and 9; `tests/validate.py` nine-purpose case. |
| 9 | Refusal precedence and categories | **Fixed (text):** the acknowledgement now lists the built order (ChainShape, Malformed, Algorithm, Extensions, CaConstraints, WrongAnchor, Linkage, Expired, WrongName) and PLAN §5.3's completeness sentence says e1 follows only an `ok` e0. **Fixed (code):** an unknown, duplicate or ungrammatical extension is `Extensions` (→ `unsupported_certificate`); DER, envelope and field failures stay `Malformed` (`decode_cert_core`, `path_check-extensions`). |
| 10 | Crypto-boundary claims overstated | **Fixed in part** (B-R3's audit: partly resolved; completed by B-R3 finding 10 and B-R4 finding 9, which separated the reviewed bridges from the H-MLDSA-* hypotheses): H-WRAP-* are "Tested only, independent review Open" (the shared crate's status); H-MLDSA-VERIFY and H-WRAP-VERIFY added to the hypotheses; `assemble`'s O1/O2/O3 stated; the unconditional log equations separated from their cryptographic reading. |
| 11 | Three-certificate chain and unknown critical extension's kind untested | **Fixed:** driver `validatechain`; tests for 1- and 3-certificate chains (`chainshape`) and for an unknown critical extension on a properly signed leaf (expects `extensions`, after W-time's change). |
| 12 | Mutation record incomplete; `plant.sh` counted any failure | **Fixed in part:** `plant.sh` classifies outcomes (proof, checker, not caught, inconclusive); faithful re-plants recorded (CSR re-encoding dropped; peer citing e1 as e0); "an entry from another operation's log" is explained as not expressible in B's code (one log in, none made). The SAN test attribution is corrected. Further twin plants stay Open. |
| 13 | Empty issuer accepted | **Fixed:** `issuer_ok` (non-empty) for every issuer; `anchor_from_root` requires a non-empty subject. |
| 14 | Local decoder restrictions need profile disposition | **Proposed B-CR7** (UTF8String-only CN, 20-octet key identifiers, pathLen < 128, one-octet KU) alongside B-CR2 (D-X3, D-X4). |
| 15 | CSR refusal categories differ from the plan | **Proposed B-CR8** (record the built meanings; all map to `badCSR`). |
| 16 | 5,617-octet CSR maximum and 8-octet serial bound | **Fixed:** `Ir.csr-max`, exported by `build_csr`; `Ir.int_pos-le8` (a lemma; not yet exported by the preparers). |
| 17 | Serial uniqueness status; exhaustion biconditional | **Fixed (status):** split into a Proved per-counter row and a Tested-only process-wide row (`IssuerIds::take` once, a run fact as F-CR1). `take`'s exhaustion biconditional added. |
| 18 | Further fixtures | **Fixed in part:** trailing-dot CSR SAN; per-certificate validity (an intermediate that expires before its leaf); an iPAddress beside the dNSName (`extensions`); the five W0-D2-1 framings and `verify_csr`'s three at the log's capacity through the driver (`validatelog`, `verifycsrlog`). Open: inspection of returned peer fields. |
| 19 | Documentation overstatements | **Fixed in part** (B-R3's audit: partly resolved; completed by B-R3 finding 10, PROOFS' SAN-prefix direction and differential scope): SPEC-REVIEW (calendar evidence, DNS refinement), HANDOFF (test list, version checks), fixture revisions. |
| 20–23 | Notes (spans, encoder octets, non-vacuous verification, `prove!` as hints) | Agreed; README qualifies `read_tlv`'s premises. |

## B-R3: Astra 6.3 (high), conformance re-review of `e322acb`

**Run:** read-only; driver hash
confirmed. **Verdict:** "Revise before phase-1 exit"; the offline mixed-chain milestone stands; no
new acceptance bypass through the core decoder. Its audit of B-R2: 1, 4, 6, 8, 11, 13 resolved;
2, 3, 7, 9, 10, 12, 16–20 partly; 5, 14, 15 not resolved (pending decisions).

| # | Finding | Disposition |
|---|---|---|
| 1 | Issuer binding absent; B-CR6 wrongly said validation always catches a mismatch | **B-CR6 corrected** (rattle-http `d653070`): validation does not catch an intermediate with the right root Name, another key's identifier and the real root key's signature, since I2 does not compare its AKI with the anchor. **Fixed** (`55d0200`): `IssuerInfo` carries the issuer key and role with `key_id ≡ ski public`; preparations record role and issuer key; `issue_by_*` refuse (`Binding`, before signing, log unchanged) unless the signing key is the preparation's issuer key and the role is theirs. |
| 2 | `PreparedCertificate.approved` and `PeerOk` weaker than the constructors | **Fixed:** `PreparedCertificate` keeps, by role, the role-model equation of its own serial and keys (`55d0200`); `PeerOk` keeps `spki ≡ spki 87 key` for its anchor and the ML-DSA-87 signature facts (`92ad78f`); the log entries stay operation-specific in `Framed`, over the caller's log. |
| 3 | Round trip still structural; `prepare_leaf` lacks `Ok → wf_tbs` | `prepare_leaf`'s `wf` **fixed** (`32ca86a`); the producer-level composition stays **Open** (README). |
| 4 | Categories for arbitrary inputs (unsupported algorithm, malformed OID, absent extensions) | **Fixed** (`dbe8ebd`): `refused_kind` for certificates the core decoder refuses (unsupported or mismatched algorithm 2, absent extensions 3, else 1), malformed extension OIDs refused by the core decoder (1); KATs and `tests/validate.py` cases. |
| 5 | Twin plants incomplete; classifier | **Fixed:** mandatory twin plants recorded (span, CSR CA extension, anchor signature, ok entry, framing; `docs/PROOFS.md`); `plant.sh` classifies timeouts and infrastructure failures first; plants are made in a checkout no other build reads (stated in PROOFS). |
| 6 | Driver coverage; process-wide uniqueness untested | **Fixed:** the driver parses run-ids with the library `run_id`/`RunId`, prints `IssuedCertificate`'s serial and entry index and the peer's fields; `tests/protocol.py` shows a second `IssuerIds::take` failing in one process. |
| 7 | README overstates; no Open rows | **Fixed:** the claims table is rewritten with premises, the hypotheses stated once, and an Open table; `encode_tbs-injective` is now a named lemma. PLAN's stronger M3 (validation of B's own chain through I1 and an OpenSSL chain) is met by `tests/validate.py`; the producer-level round trip is Open. |
| 8 | Size and fixture gaps | **Fixed in part:** exact kinds for root-as-intermediate and IP SAN; failed e0 at capacity; peer fields. Open: exporting the 8-octet serial bound; maximum-length CSR generation through the driver; both SAN directions with canonical suffixes. |
| 9 | Pending profile and CSR diagnostic decisions | Carried as B-CR7, B-CR8. |
| 10 | Documentation | **Fixed:** PROOFS' SAN-prefix direction and differential scope; HANDOFF lists B-CR1..B-CR8. B-R2 rows 10 and 19 overstated "fixed"; they now read "Fixed in part" with these corrections (reconciled in the roadmap round). |

## B-R4: Astra 6.3 (high), final-library review (rattle-pki at `d582498`/`ef67e27`)

**The run:** all programme libraries, read-only. **Verdict:** "Does not conform". Findings 1, 7, 8, 9, 12, 13 and 14 concern
rattle-pki. The orchestrator reopened B for a fix round with rulings (CR-9 brief, 20 Dec,
about 22:20 UTC). Work was done in a disposable worktree (branch `fix9`)
and fast-forwarded to `main`.

| # | Finding | Disposition |
|---|---|---|
| 1 (blocking) | `issue_by_*` binding one-directional: mismatch → `Binding` not proved; a mismatch could yield `Signing(e)` with an appended entry | **Fixed.** New `ensures mismatch`: `Err(Binding) ↔ (key or role mismatch)`; `binding` keeps the log unchanged on that path; new `ensures signing_bound`: every `Err(Signing(e))` implies the binding (with `binds` for `Ok`). Existing clause names kept (F's proofs cite `issued`). Plant "signs on a mismatch and returns the signing error", in the disposable worktree, for both functions: see `docs/PROOFS.md` "B-R4". `same_issuer` stated in README and in the I2 text proposed to the orchestrator |
| 7 | I2's preparation and assembly descriptions omit distinctions; root AKI wording | **Fixed** (docs). README "Preparation and assembly as built": per-function premises and refusal order (`prepare_root` `Validity`/`RunId`/`Serial`, issuer id from its token; `prepare_intermediate` `WrongIssuer`/`RunId`/`Validity`; `prepare_leaf_tbs` needs `length dns ≤ 253`; `assemble` proves the entry and numeric issuer equality only; key and role binding only in `issue_by_*`). Root wording: SKI only, no AKI. I2 text sent to the orchestrator |
| 8 | Diagnostic claim exceeds the shape-based classifier | **Narrowed.** README states `refused_kind`'s precedence exactly (what `cert_shape` reads, what it does not), and "What is not claimed" says the kind is not a full diagnosis. Mixed-fault examples through the driver (`tests/validate.py`, 6 checks) |
| 9 | Bridge status inconsistent; conditional rows omit H-WRAP-* | **Fixed** (docs). README separates proved log equations, the reviewed bridges H-WRAP-* (F-R1 on `406fc52` code; the later KeyGen refactor rebuilt and retested, not re-reviewed) and the H-MLDSA-* hypotheses; every conditional row names H-WRAP-SIGN or H-WRAP-VERIFY; H-TAKEONCE named for issuer ids. (THEOREM.md:192 and the shared README are rattle-http's.) |
| 12 | Driver does not call `signature()`, `spki()`, `leaf_der()`, `intermediate_der()`, `leaf_public()`, `sig_alg()`; last result predates B-CR9 | **Fixed.** `issue` prints the leaf's `signature()`; `peer` prints `spki()`, `leaf_der()`, `intermediate_der()`, `leaf_public()`; `decode` prints `TbsOut::sig_alg()`. Tests check each against independent values. Verdict and every suite rerun at the final pins (HANDOFF) |
| 13 | Mutation evidence not reproducible; `check_enrolled` location | **Fixed for this round and the mandatory set; earlier prose rows kept as history.** `tools/plant.sh` now writes `docs/plants/*.txt` with the exact diff and the refusal diagnostic; the binding plants (plus a control against the old contracts, NOT-CAUGHT as intended) and the mandatory plants were re-run that way in the disposable worktree: 27 records, 21 caught by proof, 5 inconclusive. In the inconclusive runs the patch breaks a hand proof's named fact, so the code-side "anchor signature skipped" and "leaf ok ignored" are shown only in the twin. The `check_enrolled` row is corrected to `validate/src/lib.rt` |
| 14 | `tools/b` hard-codes an absolute path of the build host; stale status; historical vs final hashes | **Fixed.** `tools/b` uses `../rattle-http/tools/slice-lock` (sibling); README status and Open table updated (CR-1 dispositions, deviations D-X3–D-X5, milestones as history); HANDOFF separates historical hashes from the final-pin result |

## CR-13 acknowledgement, 23 December 2026

The [I2 evidence update](https://github.com/mikekelly/rattle-http/blob/935ce40cd5472c8e1a3879c0a9a06ccf738dc525/docs/INTERFACES.md)
records the existing issuer-key premise of `assemble` at `c397699`. The caller must
establish `bound`, and the issued result retains that key. The `issue_by_*` wrappers
check roles. The producer round trip still allows `BadSignature`. The contracts
of the five wrapper callers cover returning calls. No PKI code changed.
