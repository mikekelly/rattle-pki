# rattle-pki

The strict DER, X.509 and PKCS#10 subset of the rattle-http programme (workstream **B: PKI and
issuance**), in [Rattle](https://github.com/anthropics/rattle) at `3237c1496`. It writes and reads
exactly the certificates and CSRs of rattle-http's `PROFILE.md` "PKI profile": an ML-DSA-87 root
and intermediate, ML-DSA-65 leaves and CSRs (RFC 9881), and provides INTERFACES.md I2 over the
shared crate's I1 `CryptoLog` wrappers.

**Status (20 Dec 2026, session 1).** M1 (interim encoder checkpoint), M2 (exact decoders and
structural checks) and M3 (the programme's first milestone: the offline mixed chain made through
I1 by the proved driver and verified by OpenSSL 3.5.5, and an OpenSSL-generated chain validated by
B's `validate_server`) are met, and every I2 function is provided with a proved contract. Astra's
conformance reviews (B-R2, B-R3, `docs/REVIEWS.md`) found obligations still missing for phase-1
exit; they are in the "Open" table. Plan: `docs/PLAN.md` revision 2;
review: `docs/REVIEWS.md`; how to resume: `docs/HANDOFF.md`.

## Crates

| Package | Crate | What |
|---|---|---|
| `//der` | `pki_der` | X.690 DER subset twin, writer (`push_tlv`, `push_int_pos`), exact reader `read_tlv` |
| `//time` | `pki_time` | UTCTime ↔ POSIX seconds, 1970–2049: `utc_time`, `parse_utc`, round trip |
| `//dns` | `pki_dns` | canonical DNS names and `from_wire` (stand-in for I0's `DnsName` rules) |
| `//spec` | `pki_spec` | twin: X.509 writer model, signed envelope, decoder, CSR, path profile |
| `//span` | `pki_span` | `split`: exact signed-span extraction for certificates and CSRs |
| `//x509` | `pki_x509` | TBS/certificate/CRI/CSR writers, SKI, `prepare_*`, serial counters, issuer ids |
| `//csr` | `pki_csr` | `check_csr` (structural refusals) and `verify_csr` over I1 |
| `//decode` | `pki_decode` | the exact certificate decoder `decode_tbs`, `decode_cert`, and `check_path` |
| `//validate` | `pki_validate` | `validate_server` (I2 with W0-D2-1 log framing), `anchor_from_root`, `ValidatedPeer`, `check_enrolled` |
| `//pki` | `pki_api` | I2 over I1: `assemble`, `issue_by_root`, `issue_by_intermediate`, `build_csr`, `prepare_leaf` |
| `//cli` | `pkicli` | the proved driver (protocol in `cli/src/main.rt`) |

## Reproduce

```sh
tools/b build //cli:pkicli                 # verdict: slice-lock 24-31, Bazel, Rattle f33002fb…
python3 -I tests/i1_chain.py               # chain made through I1, verified by OpenSSL 3.5.5
python3 -I tests/offline_chain.py          # interim checkpoint and the OpenSSL encoder differential
python3 -I tests/spans.py                  # signed spans against OpenSSL's signature checks
python3 -I tests/validate.py               # validate_server on B's and OpenSSL's chains (M3)
python3 -I tests/csr.py; python3 -I tests/decode.py; python3 -I tests/issue.py; python3 -I tests/protocol.py
```

## Claims

Statuses as in rattle-http CONVENTIONS.md. "Proved" means AnTT checks it in a library that the
proved driver `//cli:pkicli` links (its `tools/b build` verdict exits 0). Log equations above the
I1 wrappers are proved unconditionally; reading an `ok` entry as "ML-DSA accepted" or "ML-DSA
produced this signature" needs the bridges H-WRAP-SIGN, H-WRAP-VERIFY, H-WRAP-KEYGEN (shared
crate: **Tested only**, independent review Open) and the hypotheses H-MLDSA-SIGN,
H-MLDSA-VERIFY, H-MLDSA-KEYGEN (rattle-http THEOREM.md). SHA-384 is proved in rattle-sha2.

### Encoding, decoding and spans

| Claim | Status | Where |
|---|---|---|
| DER: for `small_tag t ≡ true` and `length c < 65536`, `read_tlv (tlv t c ++ r) ≡ Some (t, c, r)`; and `read_tlv s ≡ Some x → s ≡ tlv x.0 x.1 ++ x.2` with `small_tag`, the length bound and the offsets | Proved | `der/lemmas/Tlv.antt` |
| `push_len`, `push_tlv`, `push_int_pos` write the twin's octets; `read_tlv` is two-sided against the twin, with offsets | Proved | `der/src/lib.rt` |
| `utc_time`, `parse_utc` exact; `parse_utc (utc t) ≡ Some t` for t < 2050 | Proved | `time/` |
| `canonical`, `from_wire` equal the local DNS twin, which equals the shared crate's on every input (I0 refinement) | Proved | `dns/`, `dns/lemmas/Shared.antt` |
| TBS writers for the three roles, `encode_cert`, `encode_cri`, `encode_csr` and SKI (first 20 octets of SHA-384 of the key, RFC 7093 method 2) equal the twin | Proved | `x509/src/lib.rt` |
| Sizes: every prepared TBS ≤ 3,543 octets and its certificate with an ML-DSA-87 signature ≤ 8,192 (`cert-cap`); every CSR `build_csr` writes ≤ 5,617 (`csr-max`); `int_pos n` ≤ 8 octets below 2^63 (`int_pos-le8`, a lemma not yet exported by the preparers) | Proved | `x509/`, `spec/lemmas/Ir.antt` |
| Signed spans: `split` is two-sided against `envelope`: the span is the whole first SEQUENCE TLV at its exact offset, the signature excludes the BIT STRING header, the outer SEQUENCE is the whole input, ≤ 8,192 octets; envelope completeness and exactness | Proved | `span/`, `spec/lemmas/Envelope.antt` |
| Decoder twin: `decode_tbs b ≡ Some m → encode_tbs m ≡ b × wf_tbs m`; for `wf_tbs m`, `decode_tbs (encode_tbs m) ≡ Some m`; `encode_tbs` injective on well-formed models (`encode_tbs-injective`); `wf_tbs` of the three role models under their premises (run-id printable, issuer Name non-empty, key and identifier lengths, times < 2050, a 1–253-octet printable name) | Proved | `spec/lemmas/Decode*.antt`, `spec/lemmas/Ir.antt` |
| `decode_tbs`, `decode_cert` (and the extension-relaxed `*_core`) two-sided against the twin | Proved | `decode/src/lib.rt` |
| CSR twin: `decode_cri` exact and complete; `csr-accepts` (what `build_csr` writes is read back exactly) | Proved | `spec/lemmas/Csr.antt`, `spec/lemmas/Ir.antt` |
| OpenSSL 3.5.5 builds the same root, intermediate and leaf TBS, and the same CRI, octet for octet | Tested only | `tests/offline_chain.py` |
| `split` agrees with an independent reading; OpenSSL's ML-DSA verification accepts the signature over exactly B's span and refuses the span plus one octet; refusals of trailing octets, parameters present, unused bits, wrong signature length, non-minimal and indefinite lengths, 8,193 octets | Tested only | `tests/spans.py` |
| The decoder on B's and OpenSSL's certificates, and field-level refusals beyond re-encoding (serials, DEFAULT FALSE written, duplicate and unknown extensions, OID components, KU unused bits, key lengths, parameters, CN type and length, 1969, GeneralizedTime, version) | Tested only | `tests/decode.py` |

### Issuance

| Claim | Status | Where |
|---|---|---|
| `prepare_root`, `prepare_intermediate`, `prepare_leaf_tbs`: the TBS of the role model with the token's serial and issuer; refused exactly when the token is another issuer's (`WrongIssuer`), the run-id is not 16 lower-case hex octets (`RunId`; the preparers take raw `[u8; 16]` and check it), the leaf's name is not canonical (`Name`), the root's token is not serial 1 (`Serial`), or the window is empty or not UTCTime-representable (`Validity`); every `Ok` is `wf_tbs` of its model; `PreparedCertificate` keeps "its TBS encodes a well-formed model" | Proved | `x509/src/issue.rt` |
| Serial tokens from one counter: strictly increasing from 1, `take` is `None` exactly from 2^63, carrying their issuer id; `IssuerIds::issuer` gives fresh ids, each with one counter | Proved | `x509/src/issue.rt` |
| One `IssuerIds` per process (`IssuerIds::take` succeeds once) | Tested only (a run fact, as F-CR1) | `tests/protocol.py` |
| `bootstrap_prepare`: the next two ids for root and intermediate; root serials 1 and 2, the `cat.test` leaf at the intermediate's serial 1, the intermediate's counter returned at 2; each TBS its role model's; refusals exact, ids untouched | Proved | `x509/src/issue.rt` |
| `prepare_leaf` (I2) from a `VerifiedCsr`: the TBS is `leaf_model` with the CSR's key and name; its extension list is always `leaf_exts name issuer_key_id` (cA FALSE, digitalSignature), whatever the CSR requested (`no_ca`) | Proved | `pki/src/leaf.rt` |
| Issuer binding (B-CR6, B-R3 finding 1): `IssuerInfo` carries the issuer's public key and role, with `key_id ≡ ski public` as invariant; every `PreparedCertificate` records its role (root self-certificate, intermediate, leaf) and its issuer's key; `issue_by_root` signs only roles root-self and intermediate, and `issue_by_intermediate` only leaves, and both only when the preparation's issuer key is the signing key (`Binding` otherwise, before any signing, log unchanged). So the signing key is the key whose identifier the TBS's AKI carries | Proved | `x509/src/issue.rt`, `pki/src/lib.rt` |
| `PreparedCertificate`'s invariant: by role, its TBS is `encode_tbs` of the root, intermediate or leaf model of its own serial and keys, well formed, with the issuer's identifier `ski` of the recorded issuer key; `prepare_leaf` exports `Ok → wf_tbs` | Proved | `x509/src/issue.rt`, `pki/src/leaf.rt` |
| `assemble`: the DER is `encode_cert p.tbs 87 sig`, given the caller's `ok` Sign/CertIssue entry over exactly that TBS under the issuer key (I2's `requires`, a proved caller obligation); `IssuedCertificate` keeps the whole prepared certificate | Proved | `pki/src/lib.rt` |
| `issue_by_root`, `issue_by_intermediate`: one signing through I1 and the assembly; the log gains exactly the Sign entry at the recorded index; `LogFull` exactly at capacity, log unchanged; any other signing error appends exactly the one unsuccessful entry; no refusal after a successful signing. O1: M is the TBS, the key role-typed; O2 proved above the wrapper; O3 given H-MLDSA-SIGN | Proved, given H-MLDSA-SIGN | `pki/src/lib.rt` |
| `build_csr`: a canonical name (`Name` exactly otherwise, log unchanged); `Ok d` is `encode_csr (encode_cri k true dns) t` for the `t` of the one `ok` CsrSelf Sign entry over exactly that CRI, `read_csr d ≡ Some (cri, t, k, true, dns)` (so `Accepts`), `length d ≤ 5,617`; error framing as above | Proved, given H-MLDSA-SIGN | `pki/src/lib.rt` |
| B's root (87), intermediate (87), leaves (65) and CSR made by the proved driver through I1 are accepted by OpenSSL 3.5.5 (`x509 -text`, `verify -x509_strict -purpose sslserver -verify_hostname`, `req -verify`); their keys equal OpenSSL's ML-DSA KeyGen of the same seeds | Tested only | `tests/i1_chain.py`, `testdata/chain2/` |
| The CA side of a finalize: an OpenSSL CSR with a fresh key → `verify_csr` → `prepare_leaf` → `issue_by_intermediate`; OpenSSL verifies the leaf; the key is the CSR's, the extensions the profile's; CA requests and other names refused | Tested only | `tests/issue.py` |

### Verification and validation

| Claim | Status | Where |
|---|---|---|
| `check_csr` equals the CSR twin's check, every structural refusal kind in order | Proved | `csr/src/lib.rt` |
| `verify_csr`: structural refusals with the log unchanged; `LogFull` distinct, log unchanged; with room, exactly one CsrSelf Verify entry over exactly the CSR's key, CRI span and signature, and `Ok` iff its ok bit; every `VerifiedCsr` carries `read_csr der ≡ Some p` with its key and canonical name. O1, O2 proved; O3 given H-MLDSA-VERIFY | Proved, given H-MLDSA-VERIFY | `csr/` |
| `check_path` is two-sided against `path_check` (first failing kind: Malformed, Algorithm, Extensions, CaConstraints, WrongAnchor, Linkage, Expired, WrongName; `ChainShape` is `validate_server`'s, before these), for arbitrary input: a well-formed but unsupported or mismatched AlgorithmIdentifier is `Algorithm`, an absent extensions field or an unknown or duplicate extension is `Extensions`, a malformed extension OID or any other DER failure is `Malformed`, characterised exactly by `path_check-malformed` (B-R3 finding 4); issuers non-empty; EKU any non-empty list containing serverAuth | Proved | `decode/src/lib.rt`, `spec/specs/Path.antt`, `spec/lemmas/DecodeCore.antt` |
| `validate_server` (I2 with W0-D2-1): `ChainShape`, then each structural kind with the log unchanged, then exactly one of the five framings, with e0 = (anchor key, intermediate's TBS span, its signature) and e1 = (intermediate's decoded key, leaf's TBS span, its signature); `Ok p` gives both DERs, the leaf's decoded key and validity, identity = expected, SHA-384 of the anchor's SPKI and indices (n, n + 1). O1, O2 proved; O3 given H-MLDSA-VERIFY | Proved, given H-MLDSA-VERIFY | `validate/` |
| Every `ValidatedPeer` carries `PeerOk`: for some anchor (subject, key, SPKI) with `SPKI ≡ spki 87 key` and time, its DERs pass the path check for its identity, both are signed with ML-DSA-87, and `peer_ok` (its anchor field is SHA-384 of that SPKI); the log entries stay operation-specific in `validate_server`'s framing; `anchor_from_root` needs an ML-DSA-87 key and a non-empty subject; `check_enrolled(&ValidatedPeer, der, &Public65)` is exactly DER and key equality | Proved | `validate/` |
| Issuance-to-validation, structural: every chain from `prepare_intermediate` and `prepare_leaf_tbs`, each at its own time, with any ML-DSA-87-length signatures, passes `validate_server`'s structural check under the root's anchor, for the leaf's canonical name, at any time inside both validities, under the role-model premises (`round-trip`, `path-ok`, `chain-ok`); I-R: the root's TBS never meets the intermediate role, and the intermediate decodes to its own key | Proved | `validate/lemmas/RoundTrip.antt`, `spec/lemmas/ChainOk.antt`, `spec/lemmas/Ir.antt` |
| **M3, the programme's first milestone.** B's `validate_server` accepts B's chain made through I1, an OpenSSL-generated conforming chain, and OpenSSL's default-recipe chain with the leaf SKI suppressed (random 20-octet serials, SHA-1 identifiers, OpenSSL's order); refusals with their exact kinds (validity, names, anchors, signatures at e0 and e1, SAN shape and criticality, EKU, CA bits, AKI ≠ SKI, leaf SKI, subject, issuer, algorithms, 1- and 3-certificate chains, unknown critical extension, IP SAN, root as intermediate); the five W0-D2-1 framings at the log's capacity; the peer's fields; `check_enrolled` | Tested only | `tests/validate.py` |
| `verify_csr` on B's and OpenSSL's CSRs, every refusal kind, and its framing at capacity | Tested only | `tests/csr.py` |

### Open

| Obligation | First goal and file |
|---|---|
| The round trip over the Rattle producers (preparation, `issue_by_*`, `anchor_from_root`, `validate_server` with room and `ok` entries) as one theorem; the twin-level structural theorem and every producer's contract are proved | `validate/lemmas/RoundTrip.antt` |
| Operation-level provenance of log entries (the log's recorded id; entries not from another operation) | the caller's (I1 consumer pattern; F), stated in `PeerOk`'s comment |
| Exporting the 8-octet serial bound from the preparers; maximum-length CSR generation through the driver; both SAN directions with canonical suffixes | `x509/src/issue.rt`, `tests/` |
| I0 types at the API surface (`DnsName`, `Public65`/`Public87` in place of bytes) | every public signature |
| Profile decisions: B-CR1..B-CR8 (rattle-http WORKSTREAMS.md) | orchestrator |

## Test counts

`offline_chain` 21, `i1_chain` 19, `spans` 48, `csr` 34, `decode` 38, `validate` 60, `issue` 8,
`protocol` 13: 241 checks, all passing against OpenSSL 3.5.5 at the revision in
`docs/HANDOFF.md`. Planted bugs and their outcomes, implementation and twin separately:
`docs/PROOFS.md`.

## What is not claimed

- No general X.509, PKCS#10 or DER conformance: only PROFILE.md's subset; input outside it is
  refused. Names are compared byte for byte (PROFILE.md deviation 3). No revocation.
- Accepted-input restrictions pending profile decisions (B-CR2, B-CR7): validity 1970–2049
  (UTCTime years 1950–1969 refused), CN values UTF8String of printable ASCII, at most 64 octets,
  20-octet key identifiers, pathLen below 128, one-octet keyUsage. The validator's acceptance is
  exact only within these.
- OpenSSL 3.5.5 refuses a certificate at exactly its notAfter second (RFC 5280: inclusive); B's
  validator is inclusive. A measured peer behaviour, not a claim about OpenSSL.
- Signatures in `testdata/chain1/` are OpenSSL's (pre-I1 external signer); `chain2/` is B's
  through I1.
- No constant time, no secret erasure; fixture keys come from public seeds.
- Driver output (parsing and printing) has no contract; tests check it.
