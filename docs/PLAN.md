# rattle-pki plan (workstream B: PKI and issuance)

> **Historical.** This is the plan as revised before building (revision 2), kept as the record of
> what was planned and reviewed (B-R1). Its milestones M0–M4 are all met. It is not the current
> state: the claims, their statuses and the open obligations are in [CLAIMS.md](CLAIMS.md), the
> last result in [HANDOFF.md](HANDOFF.md). Where it names things that were built otherwise:
> `x509/src/span.rt` and `split_cert`/`split_csr` are `pki_span::split` (`span/src/lib.rt`);
> `x509/src/serial.rt` and `take_serial` are `SerialCounter::take` in `x509/src/issue.rt`;
> `spec/specs/Dns.antt` is `dns/specs/Dns.antt`; `//spec/kats` (`pki_kats`) is the KAT files under
> `spec/lemmas/`, `der/lemmas/`, `time/lemmas/` and `dns/lemmas/`; `decode_cert` and the path checks
> are `pki_decode` (`check_path` for `check_path_structure`); `decode_csr` and
> `check_csr_structure` are the CSR twin's `read_csr` and `pki_csr::check_csr`;
> `encode_cert_bytes` is `pki_x509::encode_cert`; `prepare_bootstrap_leaf` is `prepare_leaf_tbs`
> for `cat.test`; `tests/differential.py` is `tests/offline_chain.py`; and there is no
> `tests/gen_fixtures.py` (the fixtures' recipes are in `testdata/SOURCES.md`) and no
> `docs/DESIGN.md` (this plan, CLAIMS.md and SPEC-REVIEW.md hold the design). Sections 10 and 13
> are marked historical where they stand.

**Revision 2**, 20 December 2026. Revision 1 (`d97e058`) was reviewed by Astra 6.3 high
(verdict "revise before code"); revision 2 acts
on every finding (dispositions in `docs/REVIEWS.md`, "B-R1") and folds in W0-D2-1
(rattle-http `bf56157`).

The frozen inputs are rattle-http `docs/` at `bf56157`: PROFILE.md "PKI profile", INTERFACES.md
I0, I1 and I2 (with the W0-D2-1 addition), THEOREM.md (I-3, I-6, I-R, the ledger),
CONVENTIONS.md, MANIFEST.md, and DECISIONS.md item 7 (B builds from Wave 1).
Nothing here changes them. Where B needs a change, it is listed in §13 and proposed through
WORKSTREAMS.md.

**Why B exists** (WORKSTREAMS.md). TLS and enrollment can be proved only if validation returns an
authenticated key with its provenance, never a Boolean. The CA's only promise is that it signs
exactly the TBS that the profile and the reservation determine. B's load-bearing claims are:
(1) the bytes signed and checked are exactly the bytes the profile model determines, at the exact
offsets of the input; and (2) a successful validation carries the key, identity, validity and the
log entries that decided it.

## 1. Authorization, the I1 gate, and what is built before it

- **Building is authorized now.** DECISIONS.md item 7 (orchestrator, `8c65fc0`): B (PKI) starts
  building in Wave 1. This supersedes WORKSTREAMS.md's "read-only design" line for
  B (Astra B-R1 finding 1).
- **The I1 gate.** `rattle-http/shared` does not exist yet. Until WORKSTREAMS.md records that the
  I1 demonstrator passed, **no B code is written against I1**: nothing calls or names a signing or
  verification wrapper, a `CryptoLog`, `Entry`, or the I0 key types, and nothing links
  `rattle_mldsa`. `pki_api` (§2) is not started before the gate, not even uncompiled.
- **Before the gate** B builds what neither signs nor verifies: the twins, the exact DER writer and
  reader, the certificate and CSR encoders, the signed-span extraction, the exact decoders with
  their well-formedness predicates, the structural profile checks (path and CSR), name and SAN
  matching, validity, the extension sets, serial counters and the size bounds.
- **The interim encoder checkpoint (M1).** Before the gate, the signatures in the offline mixed
  chain come from OpenSSL 3.5.5 as an **external signing oracle** over the exact TBS and CRI bytes
  that B's proved driver writes (`openssl pkeyutl -sign -rawin`, empty context). Every record says
  *pre-I1, external signer*. It establishes, as **tested** interoperability: B's TBS, CRI and
  envelope encodings, and the driver's encoding and span contracts. It does **not** establish B's
  I1 signing, signature-decision provenance, `validate_server`, or the issuance-to-validation
  theorem. **The programme's first milestone is complete only at M3** (§7): both directions of
  authenticated interoperability, including `validate_server` on a genuinely OpenSSL-generated
  conforming chain.
- **I0 stand-ins.** Before the shared crate exists, B's pre-gate code uses `[u8; 1952]` and
  `[u8; 2592]` for public keys and DNS names as bytes satisfying a local transcription of
  `specs.dns.Canonical` (`spec/specs/Dns.antt`), each with a recorded refinement obligation: at
  the gate the stand-ins are replaced by the shared types, and the local predicate is deleted in
  favour of `specs.dns.Canonical` (or proved equal to it).

## 2. Layout and crates

**As built (session 1).** Besides the crates below: `//dns` (`pki_dns`, the DNS stand-in, proved
equal to the shared crate's twin), `//span` (`pki_span`, `split`), `//decode` (`pki_decode`, the
decoder and `check_path`), `//csr` (`pki_csr`, `check_csr`, `verify_csr`). The per-issuer
counters are made by `IssuerIds::issuer` (take-once ids, one counter per id) rather than only by
`bootstrap_prepare`. The claims table (now `docs/CLAIMS.md`) is the current state.

Crate names carry the `pki_` prefix. Each twin lives with the crate that implements it, so that
the delegated crates (`//der`, `//time`) depend on nothing but `std` and can be built in parallel.

| Bazel package | Crate | What | Depends on |
|---|---|---|---|
| `//der` | `pki_der` | Twin `specs/Der.antt` (X.690 subset); `lemmas/` (TLV round trip and exactness); writer and the exact reader `read_tlv` | std |
| `//time` | `pki_time` | Twin `specs/Time.antt` (UTCTime ↔ POSIX seconds); `utc_time`, `parse_utc`; the round trip lemma | std |
| `//spec` | `pki_spec` | Twin, AnTT only: `X509` (model, encoders, role models, decoder, well-formedness), `Csr`, `Dns`, `Path`; `lemmas/` | `pki_der`, `pki_time`, `@rattle_sha2//fips180` |
| `//spec/kats` | `pki_kats` | Known answers over the twin by kernel evaluation | `pki_spec` |
| `//x509` | `pki_x509` | `encode_tbs` and role writers, `encode_cert`, `encode_cri`, `encode_csr`, `prepare_*`, `bootstrap_prepare`, serial counters, `split_cert`/`split_csr`, `decode_cert`/`decode_csr`, `check_path_structure`, `check_csr_structure` | `pki_der`, `pki_time`, `pki_spec`, `@rattle_sha2//sha2` |
| `//pki` | `pki_api` | **After the gate only:** I2 over I1 | `pki_x509`, `rattle_http_shared` |
| `//cli` | `pkicli` (binary) | The proved driver; calls every public function | all |

Tests: `tests/*.py` (`python3 -I`, standard library) against `bazel-bin/cli/pkicli` and OpenSSL.
Docs: `DESIGN.md`, `SPEC-REVIEW.md`, `PORTING.md`, `PROOFS.md`, `HANDOFF.md`, `REVIEWS.md`;
README with the claims table.

Pins: Rattle `3237c1496` by `local_path_override(path = "../rattle/rattle")`, compiler SHA-256
`f33002fb…` checked before builds; `rattle_sha2` `c8a2f372` by `git_override`. At the gate:
`rattle_http_shared` by `local_path_override(path = "../rattle-http/shared")` at a recorded clean
commit, `rattle_mldsa` `f36032f3` and `rattle_sha3` `74185faa` restated at the root.

## 3. The frozen TBS and CSR encoder: exact DER

This is the deliverable that I2 asks the plan to freeze. It is the twin `spec/specs/X509.antt`
and `Csr.antt`, written as functions. Lengths are definite and minimal (X.690 §10.1); tags are
single octets; every length below 65,536 is `[n]` (n < 128), `[0x81, n]` (128 ≤ n < 256) or
`[0x82, n div 256, n mod 256]` (256 ≤ n). Every object is capped at 8,192 octets, so **the reader
refuses `0x80`, `0x83`–`0xFF` and non-minimal `0x81`/`0x82` forms**.

Notation: `T(tag, c)` is the TLV; `SEQ(c) = T(0x30, c)`, `SET(c) = T(0x31, c)`.

### Constants

| Name | DER |
|---|---|
| `alg65` | `30 0b 06 09 60 86 48 01 65 03 04 03 12` (id-ml-dsa-65, parameters absent, RFC 9881 §2) |
| `alg87` | `30 0b 06 09 60 86 48 01 65 03 04 03 13` (id-ml-dsa-87) |
| `v3` | `a0 03 02 01 02` |
| `cn_oid` | `06 03 55 04 03` |
| extension OIDs | bc `55 1d 13`, ku `55 1d 0f`, eku `55 1d 25`, san `55 1d 11`, ski `55 1d 0e`, aki `55 1d 23` |
| `server_auth` | `06 08 2b 06 01 05 05 07 03 01` |
| `ext_req_oid` | `06 09 2a 86 48 86 f7 0d 01 09 0e` |

### TBSCertificate (RFC 5280 §4.1)

```
encode_tbs m = SEQ( v3 ‖ T(0x02, m.serial) ‖ alg_{m.sig_alg} ‖ m.issuer
                 ‖ SEQ(T(0x17, utc m.not_before) ‖ T(0x17, utc m.not_after))
                 ‖ m.subject ‖ spki m.key_alg m.key ‖ T(0xa3, SEQ(ext_1 ‖ … ‖ ext_k)) )
name_cn c   = SEQ(SET(SEQ(cn_oid ‖ T(0x0c, c))))     -- one RDN, one AVA, UTF8String
NAME_EMPTY  = 30 00
spki a k    = SEQ(alg_a ‖ T(0x03, 00 ‖ k))             -- raw key, no unused bits (RFC 9881 §4)
ext e       = SEQ(T(0x06, e.oid) ‖ (e.critical ? 01 01 ff : ε) ‖ T(0x04, e.value))
encode_cert tbs a sig = SEQ(tbs ‖ alg_a ‖ T(0x03, 00 ‖ sig))
```

- **Field order** is RFC 5280's; no unique identifiers.
- **Serials** (B-R1 finding 8): `int_pos n` = the minimal big-endian octets of n, after a `00`
  octet exactly when the first of them is `0x80` or more. So 127 is `7f`, 128 is `00 80`, 255 is
  `00 ff`, 256 is `01 00`, 32,768 is `00 80 00`. Generated serials are 1 to 2^63 − 1, so at most
  8 content octets **including** any `00`. Counters start at 1 and refuse past 2^63 − 1. (PROFILE.md
  line 179's parenthesis is wrong; §13.4 requests the editorial fix.)
- **Validity** is UTCTime `YYMMDDHHMMSSZ` for POSIX seconds `t` with `t < 2,524,608,000`
  (2050-01-01). The model's times are POSIX seconds ≥ 0, so **the accepted domain is 1970-01-01
  to 2049-12-31T23:59:59Z**: UTCTime years 50–69 (1950–1969) are representable in RFC 5280 but
  outside this model, and are refused on input (a subset decision, D-X3 in §13.2).
- **Extension order (writer).** PROFILE.md's table order: bc, ku, eku, san, ski, aki, skipping
  absent ones. The **validator** does not depend on this order (§4).

| Role | Extensions written, in order (OID, critical, extnValue contents) |
|---|---|
| Root | bc, TRUE, `30 06 01 01 ff 02 01 01`; ku, TRUE, `03 02 01 06`; ski, FALSE, `04 14 ‖ ski(root key)` |
| Intermediate | bc, TRUE, `30 06 01 01 ff 02 01 00`; ku, TRUE, `03 02 01 06`; ski, FALSE, `04 14 ‖ ski(int key)`; aki, FALSE, `30 16 80 14 ‖ ski(root key)` |
| Leaf (bootstrap and ACME) | bc, TRUE, `30 00`; ku, TRUE, `03 02 07 80`; eku, FALSE, `30 0a ‖ server_auth`; san, TRUE, `SEQ(T(0x82, dns))`; aki, FALSE, `30 16 80 14 ‖ ski(int key)` |

- The SAN value is `SEQ(T(0x82, dns))` with minimal lengths (finding 9): for a 253-octet name it
  begins `30 82 01 00 82 81 fd`, and the whole critical extension is 276 octets.
- **SKI** (RFC 7093 §2, method 2): `ski k = take 20 (SHA-384 k)` over the raw key octets. SKI and
  AKI are never critical; AKI holds only `keyIdentifier` `[0] IMPLICIT`.
- **Names**: `CN=rattle-cat test root <run-id>` and `CN=rattle-cat test intermediate <run-id>`,
  run-id 16 lower-case hex; the leaf subject is empty.
- **Validity values.** Root `[t0 − 60, t0 + 86400]`; intermediate
  `[max(now − 60, root.nb), min(now + 86400, root.na)]`; leaf and bootstrap leaf
  `[now − 60, min(now + 86400, issuer.na)]`. Each `prepare_*` returns `Err(Validity)` **exactly
  when** `now < 60`, or `nb ≥ na`, or `na ≥ 2050`, computed with checked arithmetic (no `now`
  near `u64::MAX` wraps); otherwise `Ok` (§5.1).

### PKCS#10 CertificationRequest (RFC 2986 §4)

```
encode_cri k crit dns = SEQ( 02 01 00 ‖ 30 00 ‖ spki 65 k
                           ‖ T(0xa0, SEQ(ext_req_oid ‖ SET(SEQ(ext(san, crit, SEQ(T(0x82, dns))))))) )
encode_csr cri sig = SEQ(cri ‖ alg65 ‖ T(0x03, 00 ‖ sig))
```

`build_csr` writes `crit = TRUE`; `verify_csr` accepts either (criticality is never copied into a
certificate). The `[0]` set has one element, so DER's SET OF order holds trivially.

### Sizes

Formulas, from the encoder (finding 9; Astra's arithmetic, to be confirmed by measurement and
proved as bounds): root 7,491; intermediate 7,532 (1-octet serial) to 7,539 (8-octet);
`example.test` leaf 6,856; 253-octet-name leaf with 8-octet serial 7,115; `example.test` CSR
5,361; 253-octet CSR 5,617. Proof targets: `length (encode_cert (encode_tbs m) 87 sig) ≤ 8192`
for every model a `prepare_*` accepts, and `length (encode_csr …) ≤ 5617 ≤ 8192` for every name
`Canonical` admits. Tests cover both sides of each length-form transition (127/128, 255/256) and
of the 8,192-octet input caps.

## 4. The twins and the decoders

Each twin is total AnTT over `List ℕ`, written from the standard and reviewed in
`docs/SPEC-REVIEW.md` against X.690, RFC 5280, RFC 2986, RFC 9881, RFC 7093, RFC 9525.

### 4.1 DER (`der/specs/Der.antt`)

`len_octets`, `tlv`, `int_pos`, `read_len`, `read_tlv : List ℕ → Option (ℕ × List ℕ × List ℕ)`
(tag, contents, rest), refusing octets ≥ 256, high-tag tags, `0x80`, `0x83`+ and non-minimal
lengths. Lemmas: **round trip** `read_tlv (tlv t c ++ r) ≡ Some (t, c, r)` for single-octet `t`
and `length c < 65536`; **exactness** `read_tlv s ≡ Some (t, c, r) → s ≡ tlv t c ++ r`; and the
**offset form** the span contracts need: `read_tlv s ≡ Some (t, c, r) →
length s ≡ 1 + length (len_octets (length c)) + length c + length r`.

### 4.2 Time (`time/specs/Time.antt`)

`utc : ℕ → List ℕ` (Hinnant's `civil_from_days`), `parse_utc : List ℕ → Option ℕ` = digit read,
range checks, `days_from_civil`, then **`t < T2050` and `utc t ≡ input`** (finding 10: the range
is in the result, not only implied). Lemmas: exactness (`parse_utc b ≡ Some t → utc t ≡ b ×
t < T2050`, immediate) and the round trip `t < T2050 → parse_utc (utc t) ≡ Some t` (Open until
proved; validation soundness does not need it, completeness does).

### 4.3 X.509 (`spec/specs/X509.antt`): generic model, well-formedness, decoder

**Re-encoding establishes framing, not field canonicality** (finding 2). The decoder reads a
candidate model with `read_tlv`, then accepts only if (a) every primitive field satisfies its
well-formedness predicate and (b) re-encoding the candidate gives the input. (b) gives exact
framing: every octet consumed, every length minimal, the signed span exactly the first element.
(a) gives field canonicality, stated per field:

| Field | `WfTbs` / `WfCert` requires |
|---|---|
| serial | 1–20 octets, first < `0x80` (positive), not `00` followed by < `0x80` (minimal), not the single octet `00` (RFC 5280 §4.1.2.2) |
| sig_alg, key_alg | 65 or 87 (exactly the 13-octet identifiers; parameters present are refused by (b) since the identifier is a constant) |
| key | exactly 1,952 octets for 65, 2,592 for 87 |
| issuer, subject | `NAME_EMPTY` or `name_cn c` with `c` 1–64 octets of printable ASCII `0x20`–`0x7e` (subset decision D-X4: ASCII CNs only, a subset of UTF8String; 64 **octets**, narrower than 64 characters) |
| times | each read by `parse_utc` (so in range, canonical, `Z`, seconds present) |
| extensions | each OID is one of the six known contents (unknown OIDs, critical or not, are refused: the validator implements no extension it does not require); OIDs pairwise distinct; `critical` encoded only as `01 01 ff` (DEFAULT FALSE never explicit, by (b)); each value satisfies its OID's exact grammar below |
| outer | outer algorithm byte-equal to the TBS signature algorithm; signature exactly 3,309 octets (65) or 4,627 (87); BIT STRING unused-bits octet 0 |

Extension value grammars (`ext_value_ok oid v`): **bc** `v ≡ SEQ([])` or `SEQ(01 01 ff)` or
`SEQ(01 01 ff ‖ T(2, [n]))` with n < 128; **ku** `v ≡ T(3, [u, b])` with `u < 8`, the low `u` bits
of `b` zero and bit `u` set (named-bit minimal, one octet: bits 0–7); **eku** `v ≡ SEQ(oids)`, 1–8
OIDs each `T(6, o)` with `o` well-formed base-128 (no `0x80` leading a component, last octet
< `0x80`, non-empty); **san** `v ≡ SEQ(gns)` where every GeneralName is `T(0x82, d)` (dNSName) with
`d` 1–253 printable ASCII octets — **any other GeneralName type is refused**; **ski** `v ≡ T(4, id)`
with `id` 20 octets; **aki** `v ≡ SEQ(T(0x80, id))` with `id` 20 octets (no issuer/serial fields).

The decoded model keeps every received byte string as received (the SAN `d` octets are the
presented ones; `dns_name_from_wire` is applied only in the identity comparison, finding 11).

**Lemmas** (finding 3): the **envelope theorem** — `split_cert d ≡ Some (t, a, s)` iff
`d ≡ encode_cert t a s` with `t` one complete `SEQ` TLV, `a ∈ {65, 87}`, `|s|` the size for `a`,
`|d| ≤ 8192`; the **model theorem** — for `WfTbs m`,
`decode_cert (encode_cert (encode_tbs m) a s) ≡ Some (m, a, s)`, hence **injectivity of
`encode_tbs` on every field** over well-formed models; `WfTbs` holds for every role model a
`prepare_*` accepts (so injectivity covers every issuer and validator model). The same pair for
CRI/CSR. Projections (`tbs_span`, `sig`, `spki_key65`, `spki_key87`, `validity`, `issuer`,
`subject`, `exts`) are defined once from `decode_cert` and used by the splitter, the decoder and
I1's messages alike.

### 4.4 CSR (`spec/specs/Csr.antt`)

`decode_csr` (same technique) and the I2 vocabulary: `Accepts d` (exact DER, `|d| ≤ 8192`,
version 0, empty subject, ML-DSA-65 SPKI with 1,952-octet key, exactly one attribute
`extensionRequest` with exactly one Extensions value holding exactly one extension, SAN, either
criticality, exactly one GeneralName, a dNSName that is **`Canonical` as received** (no case
folding for CSRs, finding 11), signature algorithm id-ml-dsa-65, signature 3,309 octets),
`cri_span`, `sig`, `spki_key`, `names`.

### 4.5 Path (`spec/specs/Path.antt`)

`specs.path.Valid anchor chain expected now`, I2's list with **set semantics** (finding 7):

- **Shape.** `chain` is exactly [leaf, intermediate]; both decode (`WfCert`), v3.
- **Algorithms.** Intermediate: SPKI ML-DSA-87, TBS and outer signature algorithm ML-DSA-87.
  Leaf: SPKI ML-DSA-65, signature algorithm ML-DSA-87 (it is signed by the intermediate).
- **Extensions, as sets.** OIDs pairwise distinct (already in `WfCert`), the OID set equal to the
  role's set, each with the role's criticality and value:
  intermediate {bc `cA TRUE, pathLen 0` critical; ku exactly keyCertSign+cRLSign critical; ski;
  aki} — ski and aki non-critical; leaf {bc `cA FALSE` critical; ku exactly digitalSignature
  critical; eku non-critical **containing** serverAuth; san critical; aki non-critical}.
- **Names and links.** Intermediate issuer byte-equal to the anchor subject, and the intermediate
  subject non-empty; leaf issuer byte-equal to the intermediate subject; leaf subject empty.
- **Key identifiers.** Leaf AKI keyIdentifier byte-equal to the intermediate's SKI. (The
  intermediate's AKI is not compared with the anchor: I2 does not require it, finding 17.)
- **Identity.** The leaf SAN has **exactly one** GeneralName, a dNSName whose
  `dns_name_from_wire` is `Some expected` (RFC 9525 §6: case-insensitive, no wildcard, no CN).
- **Time.** `nb ≤ now ≤ na` for both certificates.

Signature verification is not in `Valid`: it is the two log entries in `validate_server`'s
ensures (§5.3).

## 5. The I2 contracts

These state I2 verbatim where I2 gives text, with B's additions marked **+**. Spellings are B's.

### 5.1 Preparation, serials and bootstrap (`pki_x509`, before the gate)

```
pub struct IssuerId(u64);                     // distinct per issuer lifetime (§5.1 serials)
pub struct SerialCounter { issuer: IssuerId, next: u64 }   // not Clone/Copy; created only with its issuer
pub struct SerialAlloc { issuer: IssuerId, value: u64 }    // linear: not Clone/Copy; consumed by prepare_*
pub fn take_serial(c: &mut SerialCounter) -> Option<SerialAlloc>
  ensures { result ≡ Some a ↔ c.old.next < 2^63 }
  ensures { result ≡ Some a → a.value ≡ c.old.next × a.issuer ≡ c.old.issuer × c.new.next ≡ c.old.next + 1 × c.new.issuer ≡ c.old.issuer }
  ensures { result ≡ None → c.new ≡ c.old }    // + exhaustion never wraps or resets
pub struct PreparedCertificate { tbs: Vec<u8>, issuer: IssuerId, serial: u64, subject_public: Vec<u8>, ghost ok: { tbs ≡ specs.x509.encode_tbs (model …) } }
```

- `prepare_root(pub87, run_id, serial: SerialAlloc, now) -> Result<(PreparedCertificate, IssuerInfo), IssueError>`
  **+** `Ok ↔ 60 ≤ now × now + 86400 < T2050` (finding 12: exhaustive refusal conditions);
  `Ok (p, i) → p.tbs ≡ encode_tbs (root_model run serial.value now pub87) × p.serial ≡ serial.value
  × p.issuer ≡ serial.issuer × p.subject_public ≡ pub87 × cert_len87 (length p.tbs) ≤ 8192 ×
  i ≡ root_info …`.
- `prepare_intermediate(root: &IssuerInfo, pub87, run_id, serial, now)` and
  `prepare_bootstrap_leaf(int: &IssuerInfo, pub65, serial, now)` and the pre-gate
  `prepare_leaf_tbs(int: &IssuerInfo, pub65, dns, serial, now)`: the same shape; each **requires
  `serial.issuer ≡ issuer.id`** (finding 6) and gives `Ok` exactly when its validity window is
  non-empty and representable. The leaf's ensures is I2's:
  `p.tbs ≡ encode_tbs (leaf_model issuer serial (now − 60, min (now + 86400) issuer.not_after) public names)`.
- **+ Leaf extensions** (finding 12): `exts (leaf_model …) ≡ [BC_LEAF, KU_LEAF, EKU_SERVER,
  san_ext dns, aki_ext issuer.key_id]`, a constant list but for the approved name and the issuer's
  key identifier. With the I2 equation this is the proof that **a CSR cannot grant CA privileges**:
  for every `VerifiedCsr`, the issued TBS has bc `cA FALSE` and ku `digitalSignature`, whatever the
  CSR requested. `check_csr_structure` also refuses any requested extension but one SAN.
- **Serials** (finding 6). `IssuerState { info: IssuerInfo, id: IssuerId, counter: SerialCounter }`
  is created only by `bootstrap_prepare`; `IssuerId`s come from one `IssuerIds` counter owned by
  the caller, so the root's and the intermediate's ids differ and each issuer lifetime has exactly
  one counter. `bootstrap_prepare(ids, root_pub, int_pub, leaf_pub, run_id, now)` returns the
  three `PreparedCertificate`s and the two `IssuerState`s and **ensures**: root TBS serial 1 and
  intermediate TBS serial 2 from the root's counter; bootstrap leaf serial 1 from the
  intermediate's counter; the intermediate's counter is returned at `next ≡ 2` for ACME
  issuance; and each TBS equals its role model. **The B/F decomposition of `bootstrap`**: B's
  `bootstrap_prepare` (above) and `assemble`; F's `ca` driver signs the three TBSs through its
  signer and calls `assemble`. **Issuer-unique positive serials**, proved in B: two
  `SerialAlloc`s taken from one counter have distinct values ≥ 1, and `prepare_*` writes exactly
  the token's value into the TBS of a certificate whose issuer is the token's issuer. H2 is A's;
  F's signer confinement is F's.

### 5.2 CSR (`build_csr`, `verify_csr`)

Before the gate: `encode_cri`, `encode_csr`, `split_csr`, `decode_csr`, and
`check_csr_structure(der, order_names, prohibited) -> Result<CsrFacts, CsrError>` with
`Ok f → specs.csr.Accepts der × f.public ≡ spki_key der × f.names ≡ names der ≡ order_names ×
f.public ∉ prohibited`; each error kind exactly characterized (`Malformed` ↔ not exact DER or not
the CertificationRequest envelope; `UnsupportedProfile` ↔ exact DER but outside `Accepts`;
`NameMismatch` ↔ `Accepts` but names ≠ order; `KeyProhibited` ↔ the rest holds but the key is in
`prohibited`, compared by all 1,952 octets).

After the gate, `verify_csr(log, der, order_names, prohibited) -> Result<VerifiedCsr, CsrError>`:

```
pub struct VerifiedCsr { der: Vec<u8>, public: Public65, names: DnsNameSet, sig_entry: usize,
                         ghost ok: { specs.csr.Accepts der × public ≡ specs.csr.spki_key der × names ≡ specs.csr.names der } }
ensures { log.new.id ≡ log.old.id }
ensures { result ≡ Ok c → c.der ≡ der.now × c.names ≡ order_names.now × c.public ∉ prohibited.now
          × c.sig_entry ≡ length log.old.entries
          × log.new.entries ≡ log.old.entries ++ [Entry(Verify, CsrSelf, c.public, specs.csr.cri_span der.now, specs.csr.sig der.now, true)] }
ensures { + structural refusal (Malformed | UnsupportedProfile | NameMismatch | KeyProhibited) → log.new.entries ≡ log.old.entries }
ensures { + LogFull ↔ (structure ok × length log.old.entries ≥ LOG_LIMIT), and then log.new.entries ≡ log.old.entries }
ensures { + completeness, executable (finding 5): structure ok × length log.old.entries < LOG_LIMIT →
          log.new.entries ≡ log.old.entries ++ [Entry(Verify, CsrSelf, spki_key der, cri_span der, sig der, b)] for exactly one b,
          and (result is Ok) ↔ b ≡ true, and result ≡ Err BadSignature ↔ b ≡ false }
```

`CsrError` gains `LogFull` (a B-internal strengthening: I2 lists five kinds, and a full log must
not be reported as a bad CSR; §13.5 records it for A and F, who map it to `serverInternal`).
`build_csr(log, k, names, rnd)`: `Ok d → specs.csr.Accepts d × spki_key d ≡ k.public × names d ≡
names × log.new.entries ≡ log.old.entries ++ [Entry(Sign, CsrSelf, k.public, cri_span d, sig d,
true)]` (**+** the returned DER's CRI and signature are exactly the logged message and signature),
with I1's exact equations on the `Err` paths.

### 5.3 Path validation (`validate_server`, `check_enrolled`)

Before the gate: `decode_cert`, `split_cert`, and
`check_path_structure(anchor, chain, expected, now) -> Result<PathFacts, ValidationError>` with
`Ok f → specs.path.Valid …` and `f` holding the decoded spans and keys; each structural kind
exactly characterized, checked in this order: `ChainShape` (length ≠ 2), `Malformed`,
`Algorithm`, `Extensions`, `CaConstraints`, `WrongAnchor`, `Linkage`, `Expired`, `WrongName`.

After the gate (I2 + W0-D2-1):

```
pub struct ValidatedPeer { leaf_der: Vec<u8>, intermediate_der: Vec<u8>, leaf_public: Public65, identity: DnsName,
                           anchor: [u8; 48], leaf_validity: (UnixTime, UnixTime), entries: (usize, usize), ghost ok: { … } }
pub fn validate_server(log: &mut CryptoLog, anchor: &TrustAnchor, chain: &[&[u8]], expected: &DnsName, now: UnixTime)
    -> Result<ValidatedPeer, ValidationError>
ensures { log.new.id ≡ log.old.id }
ensures { result ≡ Ok p → specs.path.Valid anchor.now chain.now expected.now now
          × length chain ≡ 2 × p.leaf_der ≡ chain[0] × p.intermediate_der ≡ chain[1]
          × p.leaf_public ≡ specs.x509.spki_key65 chain[0] × p.identity ≡ expected.now
          × p.anchor ≡ sha384 (anchor.spki) × p.leaf_validity ≡ specs.x509.validity chain[0]
          × p.entries ≡ (length log.old.entries, length log.old.entries + 1)
          × log.new.entries ≡ log.old.entries
              ++ [Entry(Verify, CertIssue, anchor.key, tbs_span chain[1], sig chain[1], true),
                  Entry(Verify, CertIssue, spki_key87 chain[1], tbs_span chain[0], sig chain[0], true)] }
ensures { + framing on every error path (W0-D2-1; docs/REVIEWS.md):
          structural kind → log.new.entries ≡ log.old.entries;
          LogFull → log.new.entries ∈ { log.old.entries, log.old.entries ++ [e0 with ok true] } exactly as the slot count dictates;
          BadSignature → log.new.entries ≡ log.old.entries ++ [e0 false] or ++ [e0 true, e1 false] }
ensures { + completeness, executable: Valid × length log.old.entries + 2 ≤ LOG_LIMIT →
          the log gains [e0] with ok bit b0, and, only if b0, then [e1] with ok bit b1; result is Ok ↔ b0 × b1 }   // corrected after B-R2 finding 9
```

`ValidationError` = `Malformed`, `ChainShape`, `Algorithm`, `Extensions`, `CaConstraints`,
`WrongAnchor`, `Linkage`, `Expired`, `WrongName`, `BadSignature`, `LogFull`; mapped to alerts by
rattle-tls PLAN-D2 §4.5, which B agreed unchanged (docs/REVIEWS.md).

**The issuance-to-validation round trip** (I2 completeness, finding 5) is stated with all its
premises: for `root_info r`, intermediate TBS from `prepare_intermediate`, leaf TBS from
`prepare_leaf` **or `prepare_bootstrap_leaf`**, both assembled with signatures `s1`, `s0`, anchor
from the same root (`anchor_from_root`), `expected` equal (after `dns_name_from_wire`) to the leaf's
name, `now` inside both windows inclusive, and `length log.old.entries + 2 ≤ LOG_LIMIT`:
`specs.path.Valid` holds, and `validate_server` returns `Ok` iff both appended entries are `ok`.

**`TrustAnchor`** (finding 17, local representation): `{ subject: Vec<u8>, key: Public87,
spki: Vec<u8> }`, built only by `anchor_from_root(der)`, which ensures `subject ≡ subject der`,
`key ≡ spki_key87 der`, and `spki ≡ spki 87 key` byte-equal to the root's SPKI TLV. A-BOOT
stays explicit.

`check_enrolled(p, expected_der, expected_public) -> bool` with
`result ≡ true ↔ p.leaf_der ≡ expected_der.now × p.leaf_public ≡ expected_public.now`.

### 5.4 Assembly

Before the gate: `encode_cert_bytes(tbs, alg, sig) -> Vec<u8>` with
`result ≡ specs.x509.encode_cert tbs alg sig`. After the gate:

```
pub fn assemble(log: &CryptoLog, p: PreparedCertificate, sig: &Sig87, sig_entry: usize, issuer: &IssuerInfo)
    -> Result<IssuedCertificate, IssueError>
  requires { log[sig_entry] ≡ Entry(Sign, CertIssue, issuer.public, p.tbs, sig.now, true) × p.issuer ≡ issuer.id }   // the proved caller obligation (finding 12)
  ensures  { result ≡ Ok c → c.der ≡ specs.x509.encode_cert p.tbs 87 sig.now × c.prepared ≡ p × c.sig_entry ≡ sig_entry }
  ensures  { + result is Ok (no hidden refusal: the precondition is the whole condition) }
```

The precondition is kept as a proved caller obligation; B adds no runtime check that could
replace it. Linking `sig_entry` to the signer execution's production record and its log id is
F's (I4 "The signer").

## 6. Proof targets, in dependency order

1. `pki_der`: `push_len`, `push_tlv` (`out.new ≡ out.old ++ tlv t c`), `push_int_pos`; `read_tlv`
   with the twin's equation and offsets; the twin lemmas of §4.1.
2. `pki_time`: `utc_time` (`requires t < T2050`, `result ≡ utc t`); `parse_utc` exact; the round
   trip.
3. `pki_x509` writers: `encode_tbs` per role, `encode_cert_bytes`, `encode_cri`, `encode_csr`;
   `ski` through `rattle_sha2::sha384`; size bounds; `prepare_*` with exhaustive refusal;
   `take_serial`; `bootstrap_prepare`.
4. **Signed-span extraction** (finding 3): `split_cert(der) -> Option<Spans>` and `split_csr`:
   `Some s → s.tbs_start ≡ 1 + length (len_octets …) × s.tbs_end ≤ s.sig_start < s.sig_end ≡
   length der` (bounded, ordered ranges at the exact structural offsets), `slice der s.tbs ≡ one
   complete SEQ TLV including its tag and length`, `slice der s.sig` excludes the BIT STRING header
   and the unused-bits octet, the outer SEQUENCE consumes the entire input, and
   `der ≡ encode_cert (slice der s.tbs) s.alg (slice der s.sig)`; `None ↔` no such decomposition
   with `|der| ≤ 8192`. The I1 message (`tbs_span`), the splitter and the decoder use the one
   projection (proved equal).
5. Decoders `decode_cert`, `decode_csr` (two-sided against the twin); `WfTbs` of every role
   model; the model and envelope theorems (§4.3).
6. `check_path_structure`, `check_csr_structure` against `Path.Valid` and `Csr.Accepts`, every
   error kind characterized; DNS matching; the **I-R lemma** (finding 15): the root TBS
   (pathLen 1, self-issued) does not satisfy the intermediate predicate, and decoding the
   generated intermediate recovers its own key (`spki_key87 (encode_cert (encode_tbs (int_model …)) …) ≡ key`).
7. After the gate: `pki_api` (§5.2–5.4) and the round trip theorem.

## 7. Milestones

| # | Milestone | Exit |
|---|---|---|
| M0 | Scaffold, pins, first build, fixture generator | `bazel build //spec` passes; `tests/gen_fixtures.py` |
| M1 | **Interim encoder checkpoint.** §6.1–6.4, the driver | `bazel build //cli:pkicli` verdict; spans proved; B's root(87)/intermediate(87)/leaf(65) and CSR, signed by the external oracle, pass `openssl verify -x509_strict -purpose sslserver -verify_hostname example.test`, `x509 -text`, `req -verify`; OpenSSL's TBS for the same model byte-equal to B's |
| M2 | §6.5–6.6: exact decoders, structural checks | structural negatives (§8.5 part A) refused with their kinds; OpenSSL-generated conforming chains (including one with reordered extensions and an EKU with two purposes) accepted structurally |
| M3 | **Gate passed; programme first milestone.** `pki_api` | every I2 ensures proved; offline chain re-made with `sign_tbs_*`, validated by B's `validate_server` and by OpenSSL; OpenSSL-generated conforming chain validated by B's `validate_server`; signature-dependent negatives (§8.5 part B) refused |
| M4 | Plants, claims table, Astra conformance review | §9 recorded; review dispositioned |

Session time box: 19:30 UTC. Target M0, M1 and as much of M2 as proves. Each milestone is
committed when proved.

## 8. Fixtures and differential plan

OpenSSL 3.5.5 (each test checks `openssl version`) and Python's standard library. Every OpenSSL invocation uses `-CAfile` with the run's root only, `-no-CApath
-no-CAstore`, and a private directory (finding 14).

1. **Keys.** `openssl genpkey -algorithm ML-DSA-{87,65} -pkeyopt hexseed:<64 hex>` where the seed is
   the **32-octet** SHAKE-256 of a public name ("rattle-pki fixture root", …). Fixture signatures
   use deterministic signing (`-pkeyopt deterministic:1`) so fixtures are byte-reproducible; TBS
   equality and certificate equality are reported separately where signatures are hedged.
2. **The interim chain (M1).** Driver writes the root, intermediate, `example.test` leaf and
   `cat.test` bootstrap leaf TBSs for a fixed `t0` and run-id; OpenSSL signs each raw; the driver
   assembles. Then `x509 -text -noout` on each; `verify -x509_strict -purpose sslserver
   -verify_hostname example.test -attime <t>` passes at `t0`, at `nb` and at `na`, and fails at
   `na + 1`, at `nb − 1` and for `other.test`. Sizes recorded against §3.
3. **The CSR.** Driver writes the CRI (critical SAN); OpenSSL signs; the driver assembles;
   `req -verify -noout -text`. Reverse: OpenSSL builds a profile CSR (`-subj /`,
   `-addext subjectAltName=critical,DNS:example.test`, no other extension; and a non-critical
   one); `split_csr` and (M2) `decode_csr` accept both; OpenSSL's CRI equals B's for the critical
   one.
4. **Encoder differential.** OpenSSL builds the same certificates from a config matching §3: same
   order, `subjectKeyIdentifier=<hex from hashlib.sha384>` for root and intermediate,
   `subjectKeyIdentifier=none` for the leaf, AKI via `keyid:always` against the configured issuer
   SKI, `-set_serial`, `-not_before`/`-not_after`. Its TBS must equal B's byte for byte.
5. **Negative fixtures.** Part A (structural, M2), **properly signed** where practical so that a
   signature failure cannot mask the intended refusal: CSR for `other.test`; CSR names with upper
   case, a wildcard, a trailing dot, an A-label, an all-digit last label, a 64-octet label; CSR
   requesting basicConstraints `cA TRUE`, or keyUsage; CSR with a non-empty subject; CSR key
   equal to the authenticating account's key and to another account's key (`KeyProhibited`);
   parameters `05 00` present, separately, in the certificate's inner signature identifier, its
   outer one, its SPKI, the CSR's SPKI and the CSR's signature identifier; non-minimal length
   `81 05`; trailing octet; truncation; explicit `critical FALSE`; wrong unused-bit count in a
   key BIT STRING and in keyUsage; wrong key and signature lengths; duplicate extension; unknown
   critical and unknown non-critical extension; expired (`now = na + 1`) and not-yet-valid
   (`now = nb − 1`) for each certificate, and both inclusive endpoints accepted; intermediate
   issuer ≠ anchor subject (`WrongAnchor`); leaf issuer ≠ intermediate subject; AKI ≠ SKI with
   names equal (isolated); leaf subject non-empty; SAN not critical; SAN with two dNSNames; SAN
   with an `iPAddress` entry; SAN a prefix or suffix of `expected`; a mixed-case SAN in a
   certificate (accepted: RFC 9525 §6); a three-certificate chain; the root presented as the
   intermediate (pathLen 1, self-issued). Part B (signatures, M3): a flipped octet in the leaf's
   signature, in the intermediate's signature, and in the CSR's signature, each `BadSignature` at
   its own entry; a chain under another root with the same names (`BadSignature` at e0).
6. **OpenSSL's default chain** (the Wave 0 recipe: 20-octet serials, SHA-1 SKIs, OpenSSL's own
   extension order, leaf SKI present): its spans are extracted exactly (M1); its leaf is refused
   (`Extensions`: the leaf SKI is outside the leaf's set) — recorded as expected.
7. **Driver protocol** (CONVENTIONS.md): one request per line, hex in either case, status 2 on a
   malformed request, 1 on an I/O error.

## 9. Planted bugs

Each in a disposable worktree, in the implementation and in the twin separately, recorded in
`docs/PROOFS.md` as bug | where | caught by.

| Bug | Where | Expected catch |
|---|---|---|
| signed span off by one (start + 1; end + 1), for the TBS **and** the CRI, binding offsets as well as contents | `split_cert`, `split_csr` | proof of the span ensures; test (OpenSSL signature over B's span) |
| SAN compared as a prefix of `expected` | `check_path_structure` | proof (`Path.Valid`); a validly signed wrong-identity fixture |
| the intermediate's signature under the **anchor key** skipped | `validate_server` (M3) | proof (e0 in the ensures) |
| a CSR CA extension accepted | `check_csr_structure` | proof (`Accepts`); and the leaf-extension equality still forbids inheritance |
| non-minimal long-form length accepted | `read_tlv` (impl) and `read_len1` (twin), separately | proof of `read_tlv`; twin: the exactness lemma and the `81 05` KAT |
| a decision without its `ok` entry; an entry for another message, key, signature or purpose; an entry from before the operation or another log | `verify_csr`, `validate_server`, `build_csr` (M3); `assemble` through its caller obligation | proof |
| extension order swapped in the leaf writer | writer | proof; OpenSSL differential |
| SKI over the SPKI instead of the key | `ski` | proof; differential |
| the 2050 admission guard off by one second (accepts `T2050`) | `prepare_*` admission and `parse_utc` range | proof (`Ok ↔` condition); KATs at 2049-12-31T23:59:59Z and 2050-01-01T00:00:00Z |
| UTCTime year pivot read as 19YY for YY < 50 | `parse_utc` | proof; KAT |

## 10. Claims table (initial; maintained in docs/CLAIMS.md)

*Historical: the statuses below are those planned before building. Every row has since been
settled (Proved, Proved given named hypotheses, or Tested only), as docs/CLAIMS.md records; none
of the "Open" entries below is current, and the files `x509/src/span.rt`, `x509/src/serial.rt`
and `tests/differential.py` do not exist (see the note at the top).*

| Claim | Status | Where |
|---|---|---|
| DER TLV round trip and exactness (twin) | Open: `read_tlv-tlv` | `der/lemmas/` |
| `read_tlv` implements the twin | Open: `read_tlv` ensures | `der/src/lib.rt` |
| writers equal the twin (`push_tlv`, `int_pos`) | Open | `der/src/lib.rt` |
| `utc_time` and `parse_utc` exact | Open | `time/src/lib.rt` |
| UTCTime round trip | Open: `parse_utc-utc` | `time/` |
| TBS, certificate, CRI and CSR writers equal the twin; role models; size bounds | Open | `x509/src/` |
| signed-span extraction exact (certificate, CSR) | Open | `x509/src/span.rt` |
| decoders exact; model and envelope theorems; injectivity | Open | `x509/`, `spec/lemmas/` |
| structural path and CSR checks equal `Path.Valid`, `Csr.Accepts` | Open | `x509/src/` |
| issuer-unique positive serials (per counter, per issuer) | Open | `x509/src/serial.rt` |
| a CSR cannot grant CA privileges | Open | `spec/lemmas/`, `x509/` |
| I2 `verify_csr`, `validate_server`, `assemble`, `build_csr` with O1/O2 | Open, gated on I1; O1 and O2 to be **Proved**, O3 **Proved, given H-MLDSA-VERIFY / H-MLDSA-SIGN**, inside the wrapper **Reviewed** bridge H-WRAP-VERIFY / H-WRAP-SIGN | `pki/` |
| issuance-to-validation round trip | Open, gated | `pki/` |
| interim chain accepted by OpenSSL 3.5.5 | Tested only (external signer) | `tests/offline_chain.py` |
| encoder differential with OpenSSL | Tested only | `tests/differential.py` |

## 11. Risks

| Risk | Mitigation |
|---|---|
| Rattle proof effort exceeds the session | Writers and spans first; decoders by re-encoding plus explicit predicates; delegated crates in parallel; anything unproved stays **Open** with its goal, never weakened |
| AnTT step limits on kernel evaluation | KATs over small parts (lengths, integers, names, extensions); whole certificates are checked by the OpenSSL differential |
| The time round trip | Separate crate and worker; soundness never needs it |
| The I1 gate slips | M0–M2 are independent of it |
| OpenSSL differs from the twin | The differential finds it; recorded as a measured peer limitation, never a silent profile change |
| One build at a time | Every build through the programme's build lock; this checkout and one worker worktree (two output bases) |

## 12. Delegation

Workers are Senior (Opus 5.5, high), hold the **Implementing** role, report to the B lead, and
work in a separate worker worktree (branch `workers`, one output base), each owning one crate
directory, building through the programme's build lock, and never committing on `main`.

| Worker | Piece | Stop line |
|---|---|---|
| W-time | `//time`: twin `parse_utc`; `utc_time`, `parse_utc` with exact contracts; KATs; the round trip lemma | nothing outside `time/` |
| W-der | `//der`: the twin lemmas of §4.1; `read_tlv` with the twin's equation and offsets; `push_len`, `push_tlv`, `push_int_pos` | nothing outside `der/`; the twin's definitions change only with the lead's agreement |

The lead keeps the X.509, CSR, DNS and path twins, the `pki_x509` writers, spans, decoders and
checks, the driver, fixtures, plants and every claim.

## 13. Change requests (proposed, not applied)

*Historical: "proposed, not applied" was their state at revision 2. All were then decided by the
orchestrator (rattle-http WORKSTREAMS.md, CR-1, 20 Dec): 1 is B-CR1 (recorded as built); 2 is
B-CR2, now PROFILE.md revision 5's deviations D-X3 and D-X4; 3 needed no change; 4 is B-CR3
(the serial wording corrected in PROFILE.md revision 5); 5 is B-CR4 (recorded as built).*

1. **Fallible `prepare_root` and `prepare_intermediate`** (Astra: approve through change control).
   `Result<_, IssueError>` with `Ok ↔` the stated validity conditions. Affects F (bootstrap).
2. **Profile deviations to declare** (PROFILE.md Deviations 3, X.509): D-X3, validity input domain
   1970–2049 (UTCTime years 1950–1969 refused); D-X4, CN attribute values printable ASCII of at
   most 64 octets. The revision-1 requests for a fixed extension order and a singleton EKU are
   **withdrawn** (finding 7): the validator uses set semantics and EKU membership.
3. **`TrustAnchor`** is a local representation (§5.3); no change needed.
4. **Editorial**: PROFILE.md line 179 ("values below 2^63 never need a leading zero octet") is
   wrong (128 is `00 80`); the 8-octet maximum stands, including any `00`. Line 299's "at most 9
   octets" should read 8.
5. **`CsrError::LogFull`**: a full log in `verify_csr` is reported as its own kind, never as
   `BadSignature` (mirroring W0-D2-1 for `validate_server`). A and F map it to `serverInternal`.
