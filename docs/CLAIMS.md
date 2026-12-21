# Claims

The full claims of rattle-pki: what is proved, what is proved given named hypotheses, what is
tested only, what is open, and what is not claimed. These sections were the README's "Claims",
"Test counts" and "What is not claimed" until the README became a landing page. Review records,
plans and comments that cite "README" for a claims row, the "Open" table or "Preparation and
assembly as built" mean this file.

## Status

**Status (20–21 Dec 2026, after the final-library fix round B-R4).** Every I2 function is provided
with a proved contract, and the programme's first milestone holds: the offline mixed chain made
through I1 by the proved driver is verified by OpenSSL 3.5.5, and an OpenSSL-generated chain is
validated by B's `validate_server`. The orchestrator approved B-CR1–B-CR8 as built (CR-1) and
B-CR9 (CR-5); the profile restrictions they raised are now PROFILE.md revision 5's deviations
D-X3–D-X5. Astra's final-library review (B-R4, [REVIEWS.md](REVIEWS.md)) found the issuer-binding
contract one-directional; it is now two-sided (below). The roadmap round (21 Dec, branch
`roadmap`) added the round trip over the Rattle producers as one theorem (`round-trip-producers`),
the preparers' 8-octet serial bound (`serial8`), `assemble`'s key binding (`bound`), the owed
tests, rerunnable planted bugs for every row of [PROOFS.md](PROOFS.md), and moved `rattle_sha2` to
`917a2f2`. What stays open is in the ["Open"](#open) table. The last result at the final pins, and the historical hashes, are in
[HANDOFF.md](HANDOFF.md). Plan: [PLAN.md](PLAN.md) revision 2 (its milestones M1–M3 are history:
all met); reviews: [REVIEWS.md](REVIEWS.md).

"B" is this repository's workstream in the rattle-http programme (PKI and issuance). PROFILE.md,
INTERFACES.md, THEOREM.md, CONVENTIONS.md and WORKSTREAMS.md are
[rattle-http](https://github.com/mikekelly/rattle-http)'s documents (in its `docs/`). Paths in
the "Where" columns are relative to the repository root.

## Statuses and hypotheses

Statuses as in rattle-http CONVENTIONS.md. "Proved" means AnTT checks it in a library that the
proved driver `//cli:pkicli` links (its build verdict, `bazel build //cli:pkicli`, exits 0).
Three layers are kept apart (rattle-http THEOREM.md "Assumption ledger"):

- **Log equations** above the I1 wrappers (which entry is appended, over which key, message and
  signature, and when the log is unchanged) are **proved unconditionally**.
- **What a call recorded** (that an entry's `ok` and signature are the primitive's own result
  for that key, message and empty context) rests on the bridges **H-WRAP-SIGN** and
  **H-WRAP-VERIFY** (and H-WRAP-KEYGEN for the fixture keys the driver makes). These were
  **reviewed** by Astra (F-R1) on the shared code as at `406fc52`, and are also tested. The later
  KeyGen refactor (`generate_*_from`, rattle-http `fbe939b`) was rebuilt and retested by the A/F
  lead but not re-reviewed.
- **What ML-DSA means** (that an `ok` Verify entry is FIPS 204 acceptance, and that a signature is
  FIPS 204's) is the functional hypotheses **H-MLDSA-SIGN** and **H-MLDSA-VERIFY** (tested on
  vectors only).

A row whose status says "given H-WRAP-…, H-MLDSA-…" is proved for its log equations and
relies on those names only for that reading.

**For calls that return.** `validate_server`, `verify_csr`, `build_csr`, `issue_by_root` and
`issue_by_intermediate` are `#[partial]` (`validate/src/lib.rt`, `csr/src/lib.rt`,
`pki/src/lib.rt`), because the I1 wrappers they call are (rattle-http `shared/`, `sig.rt`). Their
contracts, and every row below that rests on them, hold **for calls that return**: termination
is not proved, as rattle-jose states for `verify_jws` and `sign_jws`. Every other public
function is total (it ends and does not panic): the crates `pki_der`, `pki_time`, `pki_dns`,
`pki_span`, `pki_x509`, `pki_decode`, `pki_csr` and `pki_validate` are `#![total]` (the last two
but for `verify_csr` and `validate_server`), and in `pki_api`, which has no crate-wide mark,
`prepare_leaf`, `assemble` and the `IssuedCertificate` accessors are `#[total]`. Issuer ids are unique per process by
**H-TAKEONCE** (`IssuerIds::take`, a reviewed run-time bridge, CR-1). SHA-384 is proved in
rattle-sha2.

## Encoding, decoding and spans

| Claim | Status | Where |
|---|---|---|
| DER: for `small_tag t ≡ true` and `length c < 65536`, `read_tlv (tlv t c ++ r) ≡ Some (t, c, r)`; and `read_tlv s ≡ Some x → s ≡ tlv x.0 x.1 ++ x.2` with `small_tag`, the length bound and the offsets | Proved | `der/lemmas/Tlv.antt` |
| `push_len`, `push_tlv`, `push_int_pos` write the twin's octets; `read_tlv` is two-sided against the twin, with offsets | Proved | `der/src/lib.rt` |
| `utc_time`, `parse_utc` exact; `parse_utc (utc t) ≡ Some t` for t < 2050 | Proved | `time/` |
| `canonical`, `from_wire` equal the local DNS twin, which equals the shared crate's on every input (I0 refinement) | Proved | `dns/`, `dns/lemmas/Shared.antt` |
| TBS writers for the three roles, `encode_cert`, `encode_cri`, `encode_csr` and SKI (first 20 octets of SHA-384 of the key, RFC 7093 method 2) equal the twin | Proved | `x509/src/lib.rt` |
| Sizes: every prepared TBS ≤ 3,543 octets and its certificate with an ML-DSA-87 signature ≤ 8,192 (`cert-cap`); every CSR `build_csr` writes ≤ 5,617 (`csr-max`), and the 253-octet-name CSR through the driver is exactly 5,617 (tested); `int_pos n` ≤ 8 octets below 2^63 (`int_pos-le8`), exported by every preparer (`serial8`, below) | Proved | `x509/`, `spec/lemmas/Ir.antt` |
| Signed spans: `split` is two-sided against `envelope`: the span is the whole first SEQUENCE TLV at its exact offset, the signature excludes the BIT STRING header, the outer SEQUENCE is the whole input, ≤ 8,192 octets; envelope completeness and exactness | Proved | `span/`, `spec/lemmas/Envelope.antt` |
| Decoder twin: `decode_tbs b ≡ Some m → encode_tbs m ≡ b × wf_tbs m`; for `wf_tbs m`, `decode_tbs (encode_tbs m) ≡ Some m`; `encode_tbs` injective on well-formed models (`encode_tbs-injective`); `wf_tbs` of the three role models under their premises (run-id printable, issuer Name non-empty, key and identifier lengths, times < 2050, a 1–253-octet printable name) | Proved | `spec/lemmas/Decode*.antt`, `spec/lemmas/Ir.antt` |
| `decode_tbs`, `decode_cert` (and the extension-relaxed `*_core`) two-sided against the twin | Proved | `decode/src/lib.rt` |
| CSR twin: `decode_cri` exact and complete; `csr-accepts` (what `build_csr` writes is read back exactly) | Proved | `spec/lemmas/Csr.antt`, `spec/lemmas/Ir.antt` |
| OpenSSL 3.5.5 builds the same root, intermediate and leaf TBS, and the same CRI, octet for octet | Tested only | `tests/offline_chain.py` |
| `split` agrees with an independent reading; OpenSSL's ML-DSA verification accepts the signature over exactly B's span and refuses the span plus one octet; refusals of trailing octets, parameters present, unused bits, wrong signature length, non-minimal and indefinite lengths, 8,193 octets | Tested only | `tests/spans.py` |
| The decoder on B's and OpenSSL's certificates, and field-level refusals beyond re-encoding (serials, DEFAULT FALSE written, duplicate and unknown extensions, OID components, KU unused bits, key lengths, parameters, CN type and length, 1969, GeneralizedTime, version) | Tested only | `tests/decode.py` |

## Issuance

| Claim | Status | Where |
|---|---|---|
| `prepare_root`, `prepare_intermediate`, `prepare_leaf_tbs`: the TBS of the role model with the token's serial and issuer; refused exactly when the token is another issuer's (`WrongIssuer`), the run-id is not 16 lower-case hex octets (`RunId`; the preparers take raw `[u8; 16]` and check it), the leaf's name is not canonical (`Name`), the root's token is not serial 1 (`Serial`), or the window is empty or not UTCTime-representable (`Validity`); every `Ok` is `wf_tbs` of its model; `PreparedCertificate` keeps "its TBS encodes a well-formed model" | Proved | `x509/src/issue.rt` |
| The 8-octet serial bound, exported (B-R2 finding 16, B-R3 finding 8): every `Ok p` of `prepare_root`, `prepare_intermediate`, `prepare_leaf_tbs` and I2 `prepare_leaf` has 1 ≤ serial < 2^63 and `length (int_pos serial) ≤ 8`, the TBS's serial field (`serial8`) | Proved | `x509/src/issue.rt`, `pki/src/leaf.rt` |
| Serial tokens from one counter: strictly increasing from 1, `take` is `None` exactly from 2^63, carrying their issuer id; `IssuerIds::issuer` gives fresh ids, each with one counter | Proved | `x509/src/issue.rt` |
| One `IssuerIds` per process (`IssuerIds::take` succeeds once), so issuer ids, and with them (issuer, serial) pairs, never repeat in a process | Tested, and the reviewed bridge H-TAKEONCE (CR-1, F-CR1) | `x509/src/issue.rt`, `tests/protocol.py` |
| `bootstrap_prepare`: the next two ids for root and intermediate; root serials 1 and 2, the `cat.test` leaf at the intermediate's serial 1, the intermediate's counter returned at 2; each TBS its role model's; refusals exact, ids untouched | Proved | `x509/src/issue.rt` |
| `prepare_leaf` (I2) from a `VerifiedCsr`: the TBS is `leaf_model` with the CSR's key and name; its extension list is always `leaf_exts name issuer_key_id` (cA FALSE, digitalSignature), whatever the CSR requested (`no_ca`) | Proved | `pki/src/leaf.rt` |
| Issuer binding (B-CR6; B-R3 finding 1, B-R4 finding 1), two-sided. `IssuerInfo` carries the issuer's public key and role, with `key_id ≡ ski public` as invariant; every `PreparedCertificate` records its role (0 root self-certificate, 1 intermediate, 2 leaf) and its issuer's key. For `issue_by_root` (roles 0, 1) and `issue_by_intermediate` (role 2), under their precondition `same_issuer` (the `issuer` argument is the preparation's numeric issuer id): `Err(Binding)` **exactly when** the preparation's issuer key is not the signing key's public key or its role is not one that key signs (`mismatch`), and then nothing is signed and the log is unchanged (`binding`); every `Ok` and every `Err(Signing(e))` implies the binding (`binds`, `signing_bound`). So a signing key only ever signs a TBS prepared under it: for an intermediate or a leaf, the TBS's AKI is the identifier of the signing key; for the root's self-certificate (SKI only, no AKI), the recorded issuer key is the root's own key | Proved | `x509/src/issue.rt`, `pki/src/lib.rt` |
| `PreparedCertificate`'s invariant, by role: the root's TBS is `encode_tbs (root_model run serial t0 key)` with `issuer_public ≡ subject_public` (an SKI of its own key, no AKI); an intermediate's or a leaf's TBS is `encode_tbs` of its role model under some `IssuerInfo` whose `key_id` is `ski` of the recorded issuer key (the AKI); every one well formed (`wf_tbs`) and ≤ 3,543 octets; `prepare_leaf` exports `Ok → wf_tbs` | Proved | `x509/src/issue.rt`, `pki/src/leaf.rt` |
| `assemble` (total; never refuses): the DER is `encode_cert p.tbs 87 sig`, given the caller's `ok` Sign/CertIssue entry at `sig_entry` over exactly that TBS under `issuer_public` (`signed`), `p`'s numeric issuer id equal to `issuer` (`same_issuer`) and, since the roadmap round, `p`'s recorded issuer key equal to `issuer_public` (`bound`); the result records that key and a 4,627-octet signature (`keyed`). So `assemble` now proves the **key** binding too. It does **not** check the role (the Sign entry does not say which key type made it): role binding is proved only in `issue_by_*` (CR-1, CR-5), which is the path F's signer uses and `assemble`'s only caller. `IssuedCertificate` keeps the whole prepared certificate and its signature octets (`signature()`, B-CR9) | Proved | `pki/src/lib.rt` |
| `issue_by_root`, `issue_by_intermediate`, for calls that return, after the binding: one signing through I1 and the assembly; the log gains exactly the Sign entry at the recorded index; `LogFull` exactly at capacity, log unchanged; any other signing error appends exactly the one unsuccessful entry; no refusal after a successful signing. O1: M is the TBS, the key role-typed; O2 proved above the wrapper; O3 given the bridge and hypothesis | Proved, given H-WRAP-SIGN and H-MLDSA-SIGN | `pki/src/lib.rt` |
| `build_csr`, for calls that return: a canonical name (`Name` exactly otherwise, log unchanged); `Ok d` is `encode_csr (encode_cri k true dns) t` for the `t` of the one `ok` CsrSelf Sign entry over exactly that CRI, `read_csr d ≡ Some (cri, t, k, true, dns)` (so `Accepts`), `length d ≤ 5,617`; error framing as above | Proved, given H-WRAP-SIGN and H-MLDSA-SIGN | `pki/src/lib.rt` |
| B's root (87), intermediate (87), leaves (65) and CSR made by the proved driver through I1 are accepted by OpenSSL 3.5.5 (`x509 -text`, `verify -x509_strict -purpose sslserver -verify_hostname`, `req -verify`); their keys equal OpenSSL's ML-DSA KeyGen of the same seeds | Tested only | `tests/i1_chain.py`, `testdata/chain2/` |
| The CA side of a finalize: an OpenSSL CSR with a fresh key → `verify_csr` → `prepare_leaf` → `issue_by_intermediate`; OpenSSL verifies the leaf; `signature()` is the leaf's signatureValue and OpenSSL verifies it over the TBS under the intermediate key; the key is the CSR's, the extensions the profile's; CA requests and other names refused | Tested only | `tests/issue.py` |

## Preparation and assembly as built (per function)

Each function's refusals in the order it checks them, and its premises (`requires`). "Exactly"
means the contract states both directions. This is the I2 text B proposes to the orchestrator
(B-R4 finding 7).

| Function | Premises | Refusals, in order | Notes |
|---|---|---|---|
| `prepare_root(run, serial, t0, key)` | none | `Validity` exactly when t0 < 60 or t0 + 86400 ≥ 2050-01-01; else `RunId` exactly when `run` is not 16 lower-case hex octets; else `Serial` exactly when the token's value is not 1 | No `IssuerInfo`: the root's numeric issuer id is the token's own. Role 0; issuer key = its own key. The TBS has an SKI of its key and no AKI |
| `root_info(id, run, t0, key)` | `run` hex; 60 ≤ t0; t0 + 86400 < 2050 | none | `IssuerInfo (id, root name, ski key, t0 − 60, t0 + 86400, key, 0)` |
| `prepare_intermediate(root, run, serial, now, key)` | none | `WrongIssuer` exactly when the token is not `root`'s id; else `RunId` exactly when `run` is not hex; else `Validity` exactly when now < 60, now ≥ 2050, or [max(now − 60, root nb), min(now + 86400, root na)] is empty | Role 1; issuer key = `root`'s recorded public key; AKI = `root.key_id` |
| `int_info(id, run, root, now, key)` | `run` hex; 60 ≤ now < 2050 | none | the intermediate's validity as `prepare_intermediate` gives it |
| `prepare_leaf_tbs(issuer, serial, now, key, dns)` | `length dns ≤ 253` | `WrongIssuer` exactly when the token is not `issuer`'s; else `Name` exactly when `dns` is not canonical; else `Validity` exactly when now < 60, now ≥ 2050, or [now − 60, min(now + 86400, issuer na)] is empty | Role 2; issuer key = `issuer`'s recorded key. The bootstrap leaf and the driver's leaves |
| `prepare_leaf(csr, issuer, serial, now, profile)` (I2) | none (the `VerifiedCsr` carries a canonical name) | `WrongIssuer`, then `Validity`, as above | The CSR's key and name; the profile's leaf extensions whatever the CSR asked |
| `bootstrap_prepare(ids, run, t0, root_key, int_key, boot_key)` | none | `Validity` (t0 as for the root), then `RunId`, then `Ids` exactly when fewer than two issuer ids remain; `ids` unchanged on every refusal | ids `n`, `n + 1`; root serials 1 and 2; the `cat.test` leaf at the intermediate's serial 1 |
| `assemble(log, p, sig, sig_entry, issuer_public, issuer)` | `signed`: `log[sig_entry]` is the `ok` Sign/CertIssue entry under `issuer_public` over `p`'s TBS with `sig`; `same_issuer`: `p`'s numeric issuer id is `issuer`; `bound` (roadmap round): `p`'s recorded issuer key is `issuer_public` | never refuses (total) | Key binding by its precondition; the role is not checked: role binding is `issue_by_*`'s alone |
| `issue_by_root(log, k, p, issuer, rnd)`, `issue_by_intermediate(…)` | `same_issuer` | `Binding` exactly on a key or role mismatch (log unchanged, nothing signed); else `Signing(LogFull)` exactly at `LOG_LIMIT` (log unchanged); else `Signing(e)` with the one unsuccessful entry; else `Ok` | `binds`, `signing_bound`: every non-`Binding` result has the binding |

## Verification and validation

| Claim | Status | Where |
|---|---|---|
| `check_csr` equals the CSR twin's check, every structural refusal kind in order | Proved | `csr/src/lib.rt` |
| `verify_csr`, for calls that return: structural refusals with the log unchanged; `LogFull` distinct, log unchanged; with room, exactly one CsrSelf Verify entry over exactly the CSR's key, CRI span and signature, and `Ok` iff its ok bit; every `VerifiedCsr` carries `read_csr der ≡ Some p` with its key and canonical name. O1, O2 proved; O3 given the bridge and hypothesis | Proved, given H-WRAP-VERIFY and H-MLDSA-VERIFY | `csr/` |
| `check_path` is two-sided against `path_check`, for arbitrary input. When both certificates decode: Algorithm, Extensions, CaConstraints, WrongAnchor, Linkage, Expired, WrongName, the first that fails (`ChainShape` is `validate_server`'s, before all of these); issuers non-empty; EKU any non-empty list containing serverAuth. When the decoder refuses a certificate, its kind is **shape-based** (`refused_kind`, below), not a full diagnosis | Proved | `decode/src/lib.rt`, `spec/specs/Path.antt` |
| The refused-certificate kind, exactly as proved (B-R4 finding 8, narrowed): `cert_shape` reads only the outer SEQUENCE, the TBS SEQUENCE, the outer AlgorithmIdentifier and the BIT STRING tag, and in the TBS the `[0]` version, the serial's tag, the signature AlgorithmIdentifier, four SEQUENCE tags (issuer, validity, subject, SPKI), the SPKI's AlgorithmIdentifier and whether anything follows the SPKI. A refused certificate is **Algorithm** when that shape reads and all three AlgorithmIdentifiers begin with a well-formed OID (anything after the OID is not read), and one of them is not exactly ML-DSA-65/87 with parameters absent or the outer differs from the TBS's; else **Extensions** when that shape reads and nothing follows the SPKI; else **Malformed**. So a second fault that the shape does not read (a non-minimal serial, a bad time, a malformed key BIT STRING, junk after an OID) does not change Algorithm or Extensions; `path_check-malformed` characterises Malformed in these terms; when both certificates are refused, the smaller kind | Proved | `spec/specs/Decode.antt` (`refused_kind`), `spec/lemmas/DecodeCore.antt`, KATs in `spec/lemmas/DecodeKats.antt` |
| Mixed-fault examples of that precedence through the driver: ML-DSA-44 with a non-minimal serial is `algorithm`; an ML-DSA-87 OID followed by a non-DER octet is `algorithm`; no extensions field with a GeneralizedTime notAfter, or with a key BIT STRING with unused bits 1, is `extensions`; each second fault alone is `malformed` | Tested only | `tests/validate.py` |
| `validate_server` (I2 with W0-D2-1), for calls that return: `ChainShape`, then each structural kind with the log unchanged, then exactly one of the five framings, with e0 = (anchor key, intermediate's TBS span, its signature) and e1 = (intermediate's decoded key, leaf's TBS span, its signature); `Ok p` gives both DERs, the leaf's decoded key and validity, identity = expected, SHA-384 of the anchor's SPKI and indices (n, n + 1). O1, O2 proved; O3 given the bridge and hypothesis | Proved, given H-WRAP-VERIFY and H-MLDSA-VERIFY | `validate/` |
| Every `ValidatedPeer` carries `PeerOk`: for some anchor (subject, key, SPKI) with `SPKI ≡ spki 87 key` and time, its DERs pass the path check for its identity, both are signed with ML-DSA-87, and `peer_ok` (its anchor field is SHA-384 of that SPKI); the log entries stay operation-specific in `validate_server`'s framing; `anchor_from_root` needs an ML-DSA-87 key and a non-empty subject; `check_enrolled(&ValidatedPeer, der, &Public65)` is exactly DER and key equality | Proved | `validate/src/lib.rt` |
| Issuance-to-validation, structural, at the twin level: every chain from `prepare_intermediate` and `prepare_leaf_tbs`, each at its own time, with any ML-DSA-87-length signatures, passes `validate_server`'s structural check under the root's anchor, for the leaf's canonical name, at any time inside both validities, under the role-model premises (`round-trip`, `path-ok`, `chain-ok`); I-R: the root's TBS never meets the intermediate role, and the intermediate decodes to its own key | Proved | `validate/lemmas/RoundTrip.antt`, `spec/lemmas/ChainOk.antt`, `spec/lemmas/Ir.antt` |
| **The round trip over the Rattle producers, as one theorem** (`round-trip-producers`; roadmap round). Its premises are the producers' own `ensures` clauses: `prepare_root`'s `wf` and size, `root_info`, `prepare_intermediate`'s `wf` and `ok_size`, `int_info` (same run-id and key), `prepare_leaf_tbs`'s `wf`, `ok_size` and `ok_when` (or I2 `prepare_leaf` with `VerifiedCsr::name`'s `canonical`), the signatures' lengths (`IssuedCertificate`), `anchor_from_root`'s result on the root DER that `issue_by_root` returns, and `validate_server`'s own `signed` clause on the chain [leaf, intermediate] that `issue_by_*` return, for the leaf's name, at a time inside both validities, with room for two entries. Then the anchor is (the root's Name, its key, that key's SPKI), and the result and the log are exactly one of: `Ok p` with both Verify entries `ok` and `p` this chain's validated peer; `BadSignature` with e0 not `ok`; `BadSignature` with e0 `ok` and e1 not. The two Verify entries are over exactly the key (the root's, then the intermediate's), TBS octets and signature that the issuance's two Sign entries recorded (`issued-chain`). No structural refusal and no `LogFull` can occur. For calls that return. That an `ok` Sign entry's signature gives an `ok` Verify entry is ML-DSA correctness, which is **not claimed** here (it would rest on H-WRAP-SIGN, H-WRAP-VERIFY and FIPS 204) | Proved | `validate/lemmas/RoundTrip.antt` |
| **M3, the programme's first milestone.** B's `validate_server` accepts B's chain made through I1, an OpenSSL-generated conforming chain, and OpenSSL's default-recipe chain with the leaf SKI suppressed (random 20-octet serials, SHA-1 identifiers, OpenSSL's order); refusals with their exact kinds (validity, names, anchors, signatures at e0 and e1, SAN shape and criticality, EKU, CA bits, AKI ≠ SKI, leaf SKI, subject, issuer, algorithms, 1- and 3-certificate chains, unknown critical extension, IP SAN, root as intermediate); the five W0-D2-1 framings at the log's capacity; the peer's fields through every accessor (`entries`, `leaf_validity`, `identity`, `anchor`, `leaf_der`, `intermediate_der`, `leaf_public`) and the anchor's `spki`; `check_enrolled` | Tested only | `tests/validate.py` |
| `verify_csr` on B's and OpenSSL's CSRs, every refusal kind, and its framing at capacity | Tested only | `tests/csr.py` |

## Open

| Obligation | First goal and file |
|---|---|
| Operation-level provenance of log entries (the log's recorded id; entries not from another operation) | the caller's (I1 consumer pattern; F), stated in `PeerOk`'s comment |
| I0 types at the API surface (`DnsName`, `Public65`/`Public87` in place of bytes): prepared as one coordinated step with rattle-tls and rattle-cat, not applied (the proposed signatures and every call site: [HANDOFF.md](HANDOFF.md)) | every public signature |
| Termination of `validate_server`, `verify_csr`, `build_csr`, `issue_by_root`, `issue_by_intermediate` ("for calls that return") | the I1 wrappers' `#[partial]` (rattle-http `shared/src/sig.rt`) |
| Comparing the intermediate's AKI with the anchor: not required by PROFILE.md or I2; analysed, not applied ([HANDOFF.md](HANDOFF.md)) | I2 `specs.path.Valid`, `spec/specs/Path.antt` |

## Test counts

At the roadmap round's last commit ([HANDOFF.md](HANDOFF.md)): `offline_chain` 21, `i1_chain` 23,
`spans` 48, `csr` 34, `decode` 38, `validate` 79, `issue` 10, `protocol` 13: 266 checks, all
passing against OpenSSL 3.5.5 (253 before this round). Planted bugs and their outcomes,
implementation and twin separately: [PROOFS.md](PROOFS.md), every one rerunnable with
`tools/replant.py`, with the exact diff and diagnostic of each in [plants/](plants/).

## What is not claimed

- No general X.509, PKCS#10 or DER conformance: only PROFILE.md's subset; input outside it is
  refused. Names are compared byte for byte (PROFILE.md deviation 3). No revocation.
- Accepted-input restrictions, declared as PROFILE.md revision 5 deviations (CR-1: B-CR2, B-CR7):
  D-X3 validity 1970–2049 (UTCTime years 1950–1969 refused); D-X4 CN values UTF8String of
  printable ASCII, at most 64 octets; D-X5 20-octet key identifiers, pathLen below 128,
  one-octet keyUsage. The validator's acceptance is exact only within these.
- No complete diagnosis of a refused certificate: its kind is shape-based (the Claims row on
  `refused_kind`); the refusal itself is exact.
- OpenSSL 3.5.5 refuses a certificate at exactly its notAfter second (RFC 5280: inclusive); B's
  validator is inclusive. A measured peer behaviour, not a claim about OpenSSL.
- Signatures in `testdata/chain1/` are OpenSSL's (pre-I1 external signer); `chain2/` is B's
  through I1.
- No constant time, no secret erasure; fixture keys come from public seeds.
- Driver output (parsing and printing) has no contract; tests check it.
- Termination of the five `#[partial]` functions (above): their contracts hold for calls that
  return.
- That an honestly issued chain's Verify entries are `ok` (ML-DSA correctness): the round trip
  states `Ok` exactly when they are.
