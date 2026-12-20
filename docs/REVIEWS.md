# Reviews and acknowledgements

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
**Run:** `/home/ubuntu/code/rattle/logs/astra-pki-plan/` (`question.md`, `events.jsonl`,
`verdict.md`), the read-only `codex exec` command of CONVENTIONS.md. Astra changed nothing and
ran nothing. **Verdict:** "Revise before code": the encoder design is substantially correct and
decode-by-re-encoding is sound for this subset; findings 1–7 to be addressed in a revision 2.
**Disposition:** revision 2 of `docs/PLAN.md` (this commit).

| # | Kind | Finding | Disposition |
|---|---|---|---|
| 1 | blocking | Building exceeds B's Wave 1 authorization; writing `pki_api` before the gate is implementing against I1 | **Resolved by citation and fixed.** DECISIONS.md item 7 (`8c65fc0`, which the review did not cite) authorizes B to build from Wave 1 on 24-31. `pki_api` is not started, even uncompiled, before the gate (§1). |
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
