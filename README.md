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
conformance review (B-R2, `docs/REVIEWS.md`) found contract obligations still missing; they are
listed as Open rows below until fixed. Plan: `docs/PLAN.md` revision 2;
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
```

## Claims

Statuses as in rattle-http CONVENTIONS.md. "Proved" means AnTT checks it in a library that the
proved driver `//cli:pkicli` links (its `tools/b build` verdict exits 0).

| Claim | Status | Where |
|---|---|---|
| DER: `read_tlv (tlv t c ++ r) ≡ Some (t, c, r)` (round trip) and `read_tlv s ≡ Some x → s ≡ tlv x.0 x.1 ++ x.2` (exactness), offsets | Proved | `der/lemmas/Tlv.antt` |
| `push_len`, `push_tlv`, `push_int_pos` write the twin's octets; `read_tlv` is two-sided against the twin with offsets | Proved | `der/src/lib.rt` |
| `utc_time`, `parse_utc` exact; `parse_utc (utc t) ≡ Some t` for t < 2050 | Proved | `time/src/lib.rt`, `time/lemmas/RoundTrip.antt` |
| `canonical`, `from_wire` equal the DNS twin; `from_wire` gives canonical names | Proved | `dns/` |
| I0 refinement: the local DNS twin agrees with the shared crate's on every input (`canonical-agree`; `from_wire-agree` against `dns_name_from_wire`'s model) | Proved | `dns/lemmas/Shared.antt` |
| TBS writers for root, intermediate and leaf equal `encode_tbs (role_model …)`; `encode_cert`, `encode_cri`, `encode_csr` equal the twin; SKI = first 20 octets of SHA-384(key) (RFC 7093 method 2) | Proved (SHA-384 by rattle-sha2's proof) | `x509/src/lib.rt` |
| Every prepared TBS is at most 3,543 octets, and so every certificate assembled from it with an ML-DSA-87 signature is at most 8,192 (`cert-cap`) | Proved | `x509/src/lib.rt`, `issue.rt`, `spec/lemmas/Ir.antt` |
| `prepare_root`, `prepare_intermediate`, `prepare_leaf_tbs`: the TBS of the role model with the token's serial and issuer, from a validated `RunId` (16 lower-case hex octets) and, for leaves, a canonical DNS name; `prepare_root` takes only root serial 1; refused exactly when the token is another issuer's or the window is empty or not UTCTime-representable; every `Ok` is well formed (`wf_tbs` of its model, B-R2 finding 7); `PreparedCertificate` carries the invariant "its TBS is `encode_tbs m` for a well-formed model m" (finding 3) | Proved | `x509/src/issue.rt` |
| Serial tokens from one counter: strictly increasing from 1, never past 2^63 − 1 (`take` is `None` exactly then, the counter unchanged), carrying their issuer id; `IssuerIds::issuer` hands out fresh ids, each with one counter | Proved | `x509/src/issue.rt` |
| Process-wide: one `IssuerIds` per process (`IssuerIds::take` succeeds once), so no two counters share an id | Tested only (a run fact, like the shared crate's `LogIds`, F-CR1; the contract cannot say "first call") | `x509/src/issue.rt` |
| `bootstrap_prepare` (B's half of I2 `bootstrap`): the root's and intermediate's ids are the next two; the root TBS takes root serial 1, the intermediate's root serial 2, the `cat.test` leaf the intermediate's serial 1; the intermediate's one counter is returned at 2 for ACME; each TBS is its role model's; refused exactly on the validity conditions or exhausted ids, with the ids untouched | Proved | `x509/src/issue.rt` |
| `prepare_leaf` (I2) from a `VerifiedCsr`: the TBS is `leaf_model` with the CSR's key and name and the issuer's information, and (`no_ca`) its extension list is always `leaf_exts name issuer_key_id` whatever the CSR's DER requested; refusal kinds exactly `prepare_leaf_tbs`'s; the certificate is at most 8,192 octets | Proved | `pki/src/leaf.rt` |
| **The programme's first milestone (M3).** B's `validate_server` (through I1's `verify_tbs`) accepts B's chain made through I1 and an **OpenSSL-generated** conforming chain (OpenSSL-encoded, OpenSSL-signed), and OpenSSL's default-recipe chain with the leaf SKI suppressed (random 20-octet serials, SHA-1 key identifiers, OpenSSL's extension order); and OpenSSL 3.5.5 accepts B's chain. Refusals with their kinds: expired and not yet valid (endpoints inclusive), other name, name prefix, bootstrap leaf for another name, wrong anchor name, another root key with the same names (`BadSignature` at e0), changed leaf and intermediate signatures, two dNSNames, SAN not critical, EKU without serverAuth, leaf cA TRUE, AKI ≠ SKI, a leaf SKI, a non-empty leaf subject, the wrong issuer, algorithm mismatch, the root as intermediate; accepted: mixed-case SAN, reordered extensions, EKU with two purposes | Tested only | `tests/validate.py` |
| The CA side of a finalize through I1: an OpenSSL-made CSR with a fresh key → `verify_csr` → `prepare_leaf` → `issue_by_intermediate`; OpenSSL verifies the leaf under B's root; the key is the CSR's, the extensions the profile's (criticality not copied), serial 2; CA requests and other names refused | Tested only | `tests/issue.py` |
| A CSR cannot grant CA privileges: a leaf's extension list is the constant list with only the name and the issuer's key identifier varying | Proved (equation of `leaf_exts`/`leaf_tbs`) | `x509/src/lib.rt`, `spec/specs/X509.antt` |
| Exact signed-span extraction: `split` is two-sided against `envelope`; the span is the whole first SEQUENCE TLV at its exact offset, the signature excludes the BIT STRING header, the outer SEQUENCE is the whole input, ≤ 8,192 octets; envelope theorems (completeness and exactness) | Proved | `span/src/lib.rt`, `spec/lemmas/Envelope.antt` |
| `decode_tbs`, `decode_cert` are two-sided against the twin decoder | Proved | `decode/src/lib.rt` |
| The decoder on B's and OpenSSL's certificates, and field-level refusals beyond re-encoding: redundant, negative and zero serials, 21-octet serial, explicit DEFAULT FALSE, duplicate and unknown extensions, non-minimal OID component, wrong KU unused bits, short key, key unused bits, parameters present (SPKI and TBS), inner/outer algorithm mismatch, PrintableString and 65-octet CNs, 1969, GeneralizedTime, no seconds, month 13, version v2; accepted: 20-octet serial, reordered extensions, EKU with two purposes | Tested only | `tests/decode.py` |
| Decoder twin: exactness (`decode_tbs b ≡ Some m → encode_tbs m ≡ b × wf_tbs m`), the model theorem, `wf_tbs` of the role models | Proved | `spec/lemmas/Decode*.antt` |
| `check_csr` equals the CSR twin's check, every structural refusal kind in order | Proved | `csr/src/lib.rt` |
| `assemble`: the DER is `encode_cert p.tbs 87 sig`, given the caller's `ok` Sign/CertIssue entry over exactly that TBS under the issuer key (I2's `requires`). O1: the precondition names the TBS as M and the issuer key; O2: the precondition is the caller's proved obligation (`issue_by_*` discharge it from the wrapper's suffix); O3: H-MLDSA-SIGN when the entry is read as a signature | Proved | `pki/src/lib.rt` |
| `issue_by_root`, `issue_by_intermediate`: one signing through I1 and the assembled certificate (`IssuedCertificate` keeps the whole prepared certificate); the log gains exactly that entry, at the recorded index; `LogFull` exactly at capacity with the log unchanged, any other signing error with exactly the one unsuccessful Sign entry, and no refusal after a successful signing (B-R2 finding 6). O1 proved (the wrapper builds M from the TBS; role-typed key); O2 proved; O3 **Proved, given H-MLDSA-SIGN**; inside the wrapper the bridge H-WRAP-SIGN (shared crate: **Tested only**, independent review Open). The binding of the signing key to the `IssuerInfo` the TBS was prepared under is B-CR6 (Open) | Proved, given H-MLDSA-SIGN | `pki/src/lib.rt` |
| Every CSR `build_csr` writes is at most 8,192 octets (`csr-cap`) | Proved | `spec/lemmas/Ir.antt` |
| `build_csr`: takes a canonical name (`BuildError::Name` exactly otherwise, log unchanged); on `Ok d`, `d ≡ encode_csr (encode_cri k true dns) t` for the `t` of the one `ok` CsrSelf Sign entry appended over exactly that CRI, `read_csr d ≡ Some (cri, t, k, true, dns)` (so `Accepts d`, and its key and name are `k` and `dns`), and `length d ≤ 5,617`; error paths: `LogFull` exactly at capacity with the log unchanged, any other signing error with exactly the one unsuccessful Sign entry (B-R2 findings 1, 6, 16). O1/O2 proved; O3 **Proved, given H-MLDSA-SIGN** | Proved, given H-MLDSA-SIGN | `pki/src/lib.rt`, `spec/lemmas/Ir.antt` |
| `check_enrolled(&ValidatedPeer, expected_der, &Public65)`: true exactly when the validated peer's leaf DER and key are the expected ones (I2); called by the driver after validation | Proved | `validate/src/lib.rt` |
| The offline mixed chain (root and intermediate ML-DSA-87, leaves ML-DSA-65) and CSR made by the proved driver through I1 are accepted by OpenSSL 3.5.5 (`x509 -text`, `verify -x509_strict -purpose sslserver -verify_hostname`, `req -verify`); its keys equal OpenSSL's ML-DSA KeyGen of the same seeds | Tested only | `tests/i1_chain.py`, `testdata/chain2/` |
| OpenSSL 3.5.5 builds the same root, intermediate and leaf TBS, and the same CRI, octet for octet, from a configuration of PLAN §3 | Tested only | `tests/offline_chain.py`, `testdata/chain1/` |
| `split` agrees with an independent reading, and OpenSSL's ML-DSA verification accepts the signature over exactly B's span (and refuses it over the span plus one octet), for B's and OpenSSL's certificates and CSRs; refusals of trailing octets, parameters present, unused bits, wrong signature length, non-minimal and indefinite lengths, and the 8,192/8,193 boundary | Tested only | `tests/spans.py` |
| `check_path` is two-sided against `path_check` (the first failing kind: ChainShape, Malformed, Algorithm, Extensions, CaConstraints, WrongAnchor, Linkage, Expired, WrongName; an unknown, duplicate or ill-formed extension is `Extensions`, B-R2 finding 9), and on success gives each certificate's TBS span, signature and key as decoded; issuers are never empty (finding 13); EKU any non-empty list of purposes (finding 8) | Proved | `decode/src/lib.rt`, `spec/specs/Path.antt`, `spec/lemmas/DecodeCore.antt` |
| `validate_server` (I2 with W0-D2-1): `ChainShape` first; each structural kind exactly when `path_check` gives it, log unchanged; otherwise exactly one of the five framings (`LogFull` at no slot; `BadSignature` at e0; `LogFull` after e0 with one slot; `BadSignature` at e1; `Ok` with `[e0 true, e1 true]`), with e0 = (Verify, CertIssue, anchor key, intermediate's TBS span, its signature) and e1 = (Verify, CertIssue, intermediate's key, leaf's TBS span, its signature); `Ok p` gives the leaf and intermediate DER, the leaf's decoded key and validity, the identity (`≡ expected`), SHA-384 of the anchor's SPKI and the entries' indices, and every `ValidatedPeer` carries these facts as its invariant (`PeerOk`, B-R2 finding 3); `anchor_from_root` requires an ML-DSA-87 key and a non-empty subject. O1 proved (messages are the decoded spans; keys are the anchor's and the decoded intermediate's); O2 proved (Ok only with both `ok` entries appended in this call); O3 **Proved, given H-MLDSA-VERIFY**; inside the wrapper the bridge H-WRAP-VERIFY (shared crate: **Tested only**, independent review Open) | Proved, given H-MLDSA-VERIFY | `validate/src/lib.rt`, `validate/specs/Lib.antt` |
| `verify_csr` over I1: structural refusals (in order) with the log unchanged; `LogFull` distinct, log unchanged; with room, exactly one CsrSelf Verify entry over exactly the CSR's key, CRI span and signature, and `Ok` iff its ok bit (no hidden refusal); `Ok` carries the DER, the key, the order's name and the entry's index, and every `VerifiedCsr` carries `read_csr der ≡ Some p` with its key and name as invariant (B-R2 finding 3). O1 proved (the wrapper's M is the CRI span; key from the CSR); O2 proved; O3 **Proved, given H-MLDSA-VERIFY**; inside the wrapper the bridge H-WRAP-VERIFY (shared crate: **Tested only**, independent review Open) | Proved, given H-MLDSA-VERIFY | `csr/src/lib.rt`, `csr/lemmas/Check.antt` |
| CSR twin: `decode_cri` exact and complete (`decode_cri (encode_cri k b n) ≡ Some (k, b, n)`); the key at offset 31 | Proved | `spec/lemmas/Csr.antt` |
| `verify_csr` on B's and OpenSSL's CSRs, and refusals with their kinds: other name, prohibited key, changed signature or key, trailing octet, truncation, non-minimal length, parameters present (signature and SPKI), unused bits, CA or keyUsage requested, non-empty subject, two names, upper case, wildcard, A-label, numeric TLD, 64-octet label, iPAddress, ML-DSA-87 key | Tested only | `tests/csr.py` |
| The issuance-to-validation round trip, **structural half**: the generated intermediate and leaf certificates (prepared at independent times) (any ML-DSA-87-length signatures) pass `path_check` under the root's anchor, for the leaf's canonical name, at any time inside both validities (`path-ok`, `chain-ok`) | Proved | `spec/lemmas/ChainOk.antt` |
| I-R (B's part): the root's TBS never meets the intermediate role; the generated intermediate decodes to its own model and key | Proved | `spec/lemmas/Ir.antt` |
| The issuance-to-validation round trip through `validate_server` (`round-trip`): every chain from `prepare_intermediate` and `prepare_leaf_tbs`, each prepared at its own time (any ML-DSA-87-length signatures) passes `validate_server`'s structural check under the root's anchor, for the leaf's canonical name, at any time inside both validities; its `signed` clause then gives, with room for two entries, `Ok` exactly when both appended Verify entries are `ok`. Completeness also needs H-MLDSA-VERIFY on signatures that `sign_tbs_*` made (correctness of ML-DSA), which is the programme's O3 | Proved (structure and framing); `Ok` for genuine signatures **given H-MLDSA-SIGN and H-MLDSA-VERIFY** | `validate/lemmas/RoundTrip.antt`, `spec/lemmas/ChainOk.antt`, `validate/src/lib.rt` |

**Hypotheses relied on** (rattle-http THEOREM.md ledger): H-MLDSA-SIGN, H-MLDSA-VERIFY,
H-MLDSA-KEYGEN (key generation in the driver); the bridges H-WRAP-SIGN, H-WRAP-VERIFY and
H-WRAP-KEYGEN, whose status in the shared crate is **Tested only** with independent review Open
(rattle-http `shared/README.md`); SHA-384 is proved in rattle-sha2. The log equations above the
wrappers are proved unconditionally; reading an `ok` entry as "ML-DSA accepts / produced this
signature" is what needs H-WRAP-* and H-MLDSA-*.

## Test counts (revision of this README; driver SHA-256 in docs/HANDOFF.md)

`offline_chain` 21, `i1_chain` 19, `spans` 48, `csr` 34, `decode` 38, `validate` 51, `issue` 8,
`protocol` 12: 231 checks, all passing, against OpenSSL 3.5.5. Planted bugs: `docs/PROOFS.md`
(every mandatory B and crypto-consumer plant is caught by proof).

## What is not claimed

- No general X.509, PKCS#10 or DER conformance: only PROFILE.md's subset; input outside it is
  refused. Names are compared byte for byte (PROFILE.md deviation 3). No revocation.
- Validity is limited to 1970–2049 (UTCTime years 1950–1969 refused; proposed D-X3) and CN
  values to printable ASCII of at most 64 octets (proposed D-X4).
- OpenSSL 3.5.5 refuses a certificate at exactly its notAfter second (RFC 5280: inclusive); B's
  validator is inclusive. A measured peer behaviour, not a claim about OpenSSL.
- Signatures in `testdata/chain1/` are OpenSSL's (pre-I1 external signer); `chain2/` is B's
  through I1.
- No constant time, no secret erasure; fixture keys come from public seeds.
- Driver output (parsing and printing) has no contract; tests check it.
