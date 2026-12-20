# rattle-pki plan (workstream B: PKI and issuance)

Revision 1, 20 December 2026, written by the B lead before code. It is reviewed by Astra
(CONVENTIONS.md "Astra reviews") before execution, and the review is recorded in
`rattle-http/docs/REVIEWS.md` and in this repository's `docs/REVIEWS.md`.

The frozen inputs are rattle-http `docs/` at revision 3 (`8c65fc0`): PROFILE.md "PKI profile",
INTERFACES.md I0, I1 and I2, THEOREM.md (I-3, I-6, I-R and the B rows), CONVENTIONS.md and
MANIFEST.md. Nothing here changes them. Where this plan needs a change, it is listed in §13 and
proposed through WORKSTREAMS.md.

**Why B exists** (WORKSTREAMS.md). TLS and enrollment can be proved only if validation returns an
authenticated key with its provenance, never a Boolean. The CA's only promise is that it signs
exactly the TBS that the profile and the reservation determine. So B's two load-bearing claims
are: (1) the bytes that are signed and checked are exactly the bytes that the profile model
determines, and (2) a successful validation carries the key, identity, validity and the log
entries that decided it.

## 1. Status and the I1 gate

- `rattle-http/shared` does not exist yet, and the I1 demonstrator has not passed. Until
  WORKSTREAMS.md records that it has, **no B code calls a signing or verification wrapper, holds a
  `CryptoLog`, or links `rattle_mldsa`**.
- Before the gate B builds everything that does not sign or verify: the twins, the exact DER
  writer and reader, the certificate and CSR encoders, the signed-span extraction, the exact
  decoders, the profile's structural checks, name and SAN matching, validity, and the
  extension sets.
- **The pre-gate offline chain.** The first milestone needs a real mixed chain. Before the gate,
  the *signatures* in it come from OpenSSL 3.5.5 acting as an external signing oracle over the
  exact TBS bytes that B's proved driver writes (`openssl pkeyutl -sign -rawin`, ML-DSA with an
  empty context). Everything else in the chain (every TBS byte, the certificate assembly, the
  CSR's `CertificationRequestInfo` and assembly) is B's proved code. This is labelled in every
  record as *pre-I1, external signer*. It is replaced by `sign_tbs_root`,
  `sign_tbs_intermediate` and `sign_csr` when the gate passes; nothing else changes.
- Types of I0 (`DnsName`, `Public65`, `Public87`, the role keys) are also in the shared crate.
  Before it exists B uses local stand-ins with the same representation (`[u8; 1952]`,
  `[u8; 2592]`, and DNS names as bytes satisfying a local twin of `specs.dns.Canonical`), each
  with a recorded refinement obligation: when the crate lands, the stand-in is replaced by the
  shared type and the local predicate is proved equal to `specs.dns.Canonical` (or the shared one
  is used directly).

## 2. Layout and crates

Crate names carry the `pki_` prefix and are unique in the graph.

| Bazel package | Crate | What | Depends on |
|---|---|---|---|
| `//spec` | `pki_spec` | The twin, AnTT only: `Der`, `Time`, `Dns`, `X509`, `Csr`, `Path`, `Profile`. Its lemmas go in `spec/lemmas/`. | std, `@rattle_sha2//fips180` (SHA-384 twin for SKIs) |
| `//spec/kats` | `pki_kats` | Known answers as theorems over the twin, by kernel evaluation | `pki_spec` |
| `//der` | `pki_der` | DER writer (`push_len`, `push_tlv`, minimal INTEGER, BIT STRING) and the exact reader `read_tlv` | `pki_spec` |
| `//time` | `pki_time` | Unix seconds to UTCTime and back, exact | `pki_spec` |
| `//x509` | `pki_x509` | Models, `encode_tbs`, `encode_cert`, the CSR encoders, `prepare_*`, signed-span extraction, exact decoders, structural profile checks | `pki_der`, `pki_time`, `@rattle_sha2//sha2` |
| `//pki` | `pki_api` | **After the gate:** the I2 functions over I1 (`build_csr`, `verify_csr`, `assemble`, `validate_server`, `check_enrolled`, the result types with private constructors) | `pki_x509`, `rattle_http_shared` |
| `//cli` | `pkicli` (binary) | The proved driver; calls every public function | all of the above |

Tests are `tests/*.py` (`python3 -I`, standard library only) against `bazel-bin/cli/pkicli` and
OpenSSL 3.5.5. Fixtures go in `testdata/` with `SOURCES.md`. Docs: `DESIGN.md`,
`SPEC-REVIEW.md`, `PORTING.md`, `PROOFS.md`, `HANDOFF.md`; README with the claims table.

Pins: Rattle `3237c1496` by `local_path_override(path = "../rattle/rattle")` (compiler SHA-256
`f33002fb…` checked before each build); `rattle_sha2` `c8a2f372` by `git_override`; after the gate,
`rattle_http_shared` by `local_path_override(path = "../rattle-http/shared")` and `rattle_mldsa`
`f36032f3` with `rattle_sha3` `74185faa` restated at the root (CONVENTIONS.md pin set).

## 3. The frozen TBS and CSR encoder: exact DER

This section is the B deliverable that INTERFACES.md I2 asks the plan to freeze. All lengths are
definite and minimal (X.690 §10.1). Tags are single octets. Every length below 65,536 is written
as `[n]` (n < 128), `[0x81, n]` (128 ≤ n < 256) or `[0x82, n div 256, n mod 256]`; nothing B
writes or accepts needs a longer form (every object is capped at 8,192 octets), so **the reader
refuses length forms 0x80 and 0x83–0xFF** as well as non-minimal 0x81/0x82 forms.

Notation: `T(tag, c)` is the TLV with contents `c`; `SEQ(c) = T(0x30, c)`, `SET(c) = T(0x31, c)`.

### Constants

| Name | DER |
|---|---|
| `alg65` | `30 0b 06 09 60 86 48 01 65 03 04 03 12` (id-ml-dsa-65, parameters absent, RFC 9881 §2) |
| `alg87` | `30 0b 06 09 60 86 48 01 65 03 04 03 13` (id-ml-dsa-87) |
| `v3` | `a0 03 02 01 02` |
| `cn_oid` | `06 03 55 04 03` (id-at-commonName) |
| extension OIDs | basicConstraints `55 1d 13`, keyUsage `55 1d 0f`, extKeyUsage `55 1d 25`, subjectAltName `55 1d 11`, subjectKeyIdentifier `55 1d 0e`, authorityKeyIdentifier `55 1d 23` |
| `server_auth` | `06 08 2b 06 01 05 05 07 03 01` (id-kp-serverAuth) |
| `ext_req_oid` | `06 09 2a 86 48 86 f7 0d 01 09 0e` (PKCS#9 extensionRequest) |

### TBSCertificate (RFC 5280 §4.1)

```
encode_tbs m = SEQ( v3
                 ‖ T(0x02, int_pos m.serial)        -- minimal positive INTEGER, 1..8 content octets when generated
                 ‖ alg87                            -- every certificate here is signed by an ML-DSA-87 key
                 ‖ name m.issuer
                 ‖ SEQ(T(0x17, utc m.not_before) ‖ T(0x17, utc m.not_after))
                 ‖ name m.subject
                 ‖ spki m.key_alg m.key
                 ‖ T(0xa3, SEQ(ext_1 ‖ … ‖ ext_k)) )
name (CN c) = SEQ(SET(SEQ(cn_oid ‖ T(0x0c, c))))   -- one RDN, one AVA, UTF8String (RFC 5280 §4.1.2.6)
name Empty  = 30 00
spki a k    = SEQ(alg_a ‖ T(0x03, 00 ‖ k))          -- raw key in the BIT STRING, no unused bits (RFC 9881 §4)
ext oid crit v = SEQ(T(0x06, oid) ‖ (crit ? 01 01 ff : nothing) ‖ T(0x04, v))   -- DEFAULT FALSE omitted
encode_cert tbs a sig = SEQ(tbs ‖ alg_a ‖ T(0x03, 00 ‖ sig))
```

- **Field order** is RFC 5280's: version, serialNumber, signature, issuer, validity, subject,
  subjectPublicKeyInfo, extensions. No issuerUniqueID or subjectUniqueID.
- **Validity** is UTCTime `YYMMDDHHMMSSZ` (13 octets, seconds present, `Z`), for times from
  1970-01-01 to 2049-12-31T23:59:59Z inclusive; a time at or after 2050 (Unix 2,524,608,000) is
  refused (PROFILE.md: "dates from 2050 are refused"), never written as GeneralizedTime.
- **Extension order** is the order of PROFILE.md's table: basicConstraints, keyUsage,
  extKeyUsage, subjectAltName, subjectKeyIdentifier, authorityKeyIdentifier, skipping those the
  role does not have.

| Role | Extensions, in order (OID, critical, extnValue contents) |
|---|---|
| Root | bc, TRUE, `30 06 01 01 ff 02 01 01`; ku, TRUE, `03 02 01 06`; ski, FALSE, `04 14 ‖ ski(root key)` |
| Intermediate | bc, TRUE, `30 06 01 01 ff 02 01 00`; ku, TRUE, `03 02 01 06`; ski, FALSE, `04 14 ‖ ski(int key)`; aki, FALSE, `30 16 80 14 ‖ ski(root key)` |
| Leaf (bootstrap and ACME) | bc, TRUE, `30 00`; ku, TRUE, `03 02 07 80`; eku, FALSE, `30 0a ‖ server_auth`; san, TRUE, `30 L 82 n ‖ dns`; aki, FALSE, `30 16 80 14 ‖ ski(int key)` |

- keyUsage is a DER named-bit BIT STRING with trailing zero bits removed: keyCertSign (5) and
  cRLSign (6) give one octet `0x06` with 1 unused bit; digitalSignature (0) gives `0x80` with 7.
- The leaf SAN holds exactly one dNSName, `[2] IMPLICIT IA5String` (`82 n name`), the canonical
  lower-case name (phase 1: `DnsNameSet` has exactly one name). The subject is empty, so SAN is
  critical (RFC 5280 §4.2.1.6).
- **SKI** (RFC 7093 §2, method 2): `ski k = take 20 (SHA-384 k)`, where `k` is the value of the
  subjectPublicKey BIT STRING without the unused-bits octet, i.e. the raw 1,952 or 2,592 key
  octets. SKI and AKI are never critical (RFC 5280 §4.2.1.1, §4.2.1.2). AKI carries only
  `keyIdentifier` (`[0] IMPLICIT`).
- **Names**: root `CN=rattle-cat test root <run-id>`, intermediate
  `CN=rattle-cat test intermediate <run-id>`, `<run-id>` 16 lower-case hex characters; the
  UTF8String contents are exactly those ASCII octets.
- **Serials**: per issuer counter from 1, `int_pos` minimal (a leading `00` only if the top bit
  is set, which never happens below 2^63), the allocator refuses past 2^63 − 1.
- **Validity values**: root `[t0 − 60, t0 + 86400]`; intermediate
  `[max(now − 60, root.nb), min(now + 86400, root.na)]` (inside the root's by construction);
  leaf and bootstrap leaf `[now − 60, min(now + 86400, issuer.na)]`. Each `prepare_*` refuses
  (`IssueError::Validity`) unless `60 ≤ now`, `nb < na` and `na < 2050`.

### PKCS#10 CertificationRequest (RFC 2986 §4)

```
encode_cri k crit dns = SEQ( 02 01 00                         -- version 0
                           ‖ 30 00                            -- empty subject
                           ‖ spki 65 k                        -- 1,974 octets
                           ‖ T(0xa0, SEQ( ext_req_oid         -- attributes [0] IMPLICIT SET OF Attribute: exactly one
                                         ‖ SET(SEQ(ext san_oid crit (30 L 82 n dns)))) ) )
encode_csr cri sig = SEQ(cri ‖ alg65 ‖ T(0x03, 00 ‖ sig))
```

- `build_csr` writes `crit = TRUE`. `verify_csr` accepts either criticality (the request's
  criticality is never copied: leaf extensions come only from the approved profile) and nothing
  else: one attribute, one extension, one dNSName.
- The `[0]` attribute set holds one element, so DER's SET OF ordering is trivially met.

### Sizes (generated maxima, derived from the encoder)

For a leaf with a 253-octet name: SAN extension 4 + 3 + 3 + 4 + 4 + 253 … ; the plan's twin
proves `length (encode_cert …) ≤ 8192` for every model the `prepare_*` functions accept, and the
tests record the measured sizes for `example.test` and the maximum-length name. Expected: root
and intermediate ≈ 7.4 KB, leaf ≈ 6.7 KB, CSR ≈ 5.4 KB; all under the 8,192-octet caps.

## 4. The twins (`pki_spec`)

Each is total AnTT over `List ℕ`, written from the standard, reviewed in `docs/SPEC-REVIEW.md`
against X.690, RFC 5280, RFC 2986, RFC 9881, RFC 7093 and RFC 9525.

- **`Der`**: `len_octets`, `tlv`, `int_pos` (minimal positive INTEGER contents), `read_len`,
  `read_tlv : List ℕ → Option (ℕ × List ℕ × List ℕ)` (tag, contents, rest), with refusal of
  high-tag-number tags (low five bits 31), indefinite length, length forms beyond 0x82 and
  non-minimal lengths. **Lemmas:** `read_tlv (tlv t c ++ r) ≡ some (t, c, r)` for every
  single-octet tag `t` and `length c < 65536` (round trip), and
  `read_tlv s ≡ some (t, c, r) → s ≡ tlv t c ++ r` (exactness: every octet is the tag, a minimal
  length, the contents or the rest). Together: a TLV parse is a bijection onto minimal encodings.
- **`Time`**: `utc : ℕ → List ℕ` (13 octets) through `civil_from_days` (proleptic Gregorian,
  UTC, no leap seconds, RFC 5280 §4.1.2.5.1 with YY ≥ 50 → 19YY, YY < 50 → 20YY), and
  `parse_utc : List ℕ → Option ℕ`, defined as the digit reading through `days_from_civil`
  **followed by the check `utc t ≡ input`**. Lemma targets: `parse_utc (utc t) ≡ some t` for
  `t < 2524608000` (the round trip), and `parse_utc b ≡ some t → utc t ≡ b` (exactness, immediate
  from the check).
- **`Dns`**: the local stand-in for `specs.dns.Canonical` and `dns_name_from_wire`
  (INTERFACES.md §0), character for character.
- **`X509`**: the generic certificate model (`Tbs`: serial contents, issuer and subject `Name`,
  validity times, key algorithm and key, extension list of `(oid, critical, value)`),
  `encode_tbs`, `encode_cert`; the role models `root_model`, `intermediate_model`,
  `leaf_model` (I2's `specs.x509.leaf_model issuer serial (nb, na) public names`) and
  `bootstrap_leaf_model`; `ski`; `cert_len87`; and the decoder `decode_cert`. **The decoder is
  exact by construction**: it reads a candidate model field by field with `read_tlv`, then
  accepts only if re-encoding the candidate gives the input (the technique of rattle-p384's
  `der_decode`). So `decode_cert d ≡ some (m, a, s) → d ≡ encode_cert (encode_tbs m) a s` holds
  by the check, and every octet is consumed, every length minimal and every field canonical
  without a separate argument per field. Projections for I2: `tbs_span d`, `sig d`,
  `alg d`, `spki_key65 d`, `spki_key87 d`, `validity d`, `subject d`, `issuer d`, `exts d`.
- **`Csr`**: the CSR model, `encode_cri`, `encode_csr`, `decode_csr` (same technique), and the
  I2 vocabulary `specs.csr.Accepts`, `cri_span`, `sig`, `spki_key`, `names`.
- **`Path`**: `specs.path.Valid anchor chain expected now`, exactly I2's list (shape, exact
  extension sets with criticality and values, CA bits, pathLen, KU, EKU, AKI = SKI, byte-equal
  issuer and subject links, empty leaf subject with critical SAN, exactly one dNSName equal to
  `expected` after `dns_name_from_wire`, exact algorithm identifiers, `now` inside both
  validities inclusive). Signature verification is **not** in `Valid`; it is the two log entries
  in `validate_server`'s ensures, as I2 states.

**What the validator accepts.** `decode_cert` accepts the generic model, not only B's own
output, so the validator is not tied to B's issuer: serials of 1 to 20 content octets (RFC 5280
§4.1.2.2), any `CN` UTF8String name of 1 to 64 octets or the empty name, 20-octet key
identifiers by any method. The profile is then imposed by `Path.Valid` on the decoded model.
Two strictnesses remain, and are listed as profile deviations (§13): the **extension order** is
the frozen order above, and the EKU is exactly `{serverAuth}`.

## 5. The I2 contracts as B will build them

Spellings are B's; strength is at least I2's.

| Function | Before the gate (`pki_x509`) | After the gate (`pki_api`) |
|---|---|---|
| `prepare_root`, `prepare_intermediate`, `prepare_bootstrap_leaf` | Full: `Ok p → p.tbs ≡ specs.x509.encode_tbs (role_model …) × p.serial ≡ serial.value × p.issuer ≡ issuer.id × cert_len87 (length p.tbs) ≤ 8192`; validity per §3 | unchanged |
| `prepare_leaf` | the TBS writer `leaf_tbs(public, name, issuer, serial, now)` with the same equation | `prepare_leaf(csr: &VerifiedCsr, …)` = `leaf_tbs(csr.public, csr.names, …)` |
| `encode_cert` (assembly) | `result ≡ specs.x509.encode_cert tbs alg87 sig` | `assemble` requires `log[sig_entry] ≡ Entry(Sign, CertIssue, issuer.public, p.tbs, sig, true) × p.issuer ≡ issuer.id`, a **runtime check** of that entry, `Ok c → c.der ≡ encode_cert p.tbs alg87 sig` |
| span extraction | `split_cert(der) → Option<(tbs range, alg, sig range)>`, exact both ways: `Some → der ≡ encode_cert (tbs_span) a (sig)` and `None → ¬∃ t a s. der ≡ encode_cert t a s ∧ t is one SEQ TLV`; the same for CSRs | consumed by `verify_csr` and `validate_server` |
| `decode_cert`, `decode_csr` | exact (§4) | unchanged |
| `check_csr_structure(der, order_name, prohibited)` | `Ok → specs.csr.Accepts der × names ≡ order names × key ∉ prohibited`; errors `Malformed`, `UnsupportedProfile`, `NameMismatch`, `KeyProhibited` | `verify_csr` adds the `CsrSelf` Verify entry; `BadSignature` iff the appended entry is not `ok`; completeness as I2 |
| `check_path_structure(anchor, chain, expected, now)` | `Ok → specs.path.Valid …` and the decoded fields; every `ValidationError` kind | `validate_server` adds the two `CertIssue` Verify entries (anchor key over the intermediate's TBS span; intermediate key over the leaf's), and builds `ValidatedPeer` with private constructor and ghost invariant |
| `build_csr` | `encode_cri` writer and `encode_csr` assembly | signs through `sign_csr`, `Ok d → specs.csr.Accepts d × spki_key d ≡ k.public × names d ≡ names` |
| `check_enrolled` | — | `result ≡ true ↔ p.leaf_der ≡ expected_der × p.leaf_public ≡ expected_public` |

- **Serials.** `SerialAlloc` is a linear token (not `Clone`, not `Copy`) taken from a per-issuer
  `SerialCounter { issuer: IssuerId, next }` whose `take` ensures `value ≡ old.next`,
  `new.next ≡ old.next + 1`, refusing at 2^63. **Issuer-unique positive serials** is proved as:
  every token from one counter has a distinct value ≥ 1 (the counter is strictly increasing and
  owned by move), and `prepare_*` writes exactly the token's value. The bootstrap and ACME leaves
  share the intermediate's counter (H2 is A's; B provides the counter and the equation).
- **A CSR cannot grant CA privileges.** Proved structurally: `leaf_model` takes from the CSR only
  its key and names, and its extension list is the constant leaf list; so for every CSR the
  issued TBS has bc `cA FALSE` and ku `digitalSignature`. Separately, `check_csr_structure`
  refuses any extension other than one SAN (`UnsupportedProfile`).
- **Key separation (RFC 8555 §11.1).** `prohibited` is a key set (`KeySet`, a list of 1,952-octet
  and 2,592-octet keys, compared by full bytes); `KeyProhibited` exactly when the CSR key is in
  it. B's contract is the membership check; the content of the set (all account keys, both issuer
  keys, the `cat.test` key) is A's H11 and F's binding.
- **Errors.** `CsrError` = `Malformed` (not exact DER, or not the CertificationRequest shape),
  `UnsupportedProfile` (exact DER but outside the profile: algorithm, version, subject, attribute
  or extension set), `NameMismatch`, `KeyProhibited`, `BadSignature`. `ValidationError` =
  `Malformed`, `ChainShape`, `Algorithm`, `Extensions`, `CaConstraints`, `Linkage` (issuer name
  or AKI/SKI), `WrongAnchor`, `Expired` (or not yet valid), `WrongName`, `BadSignature`. Each
  refusal kind in WORKSTREAMS.md's exit list maps to one kind, and the ensures state which
  predicate failed for each.

## 6. Proof targets

Ordered by dependency. Each is a Rattle `ensures` proved in a linked driver, or an AnTT lemma.

1. `pki_der`: `push_len`, `push_tlv` (`out.new ≡ out.old ++ tlv t c`), `int_pos`, and
   `read_tlv(buf, at)` with the twin's equation.
2. `pki_spec.Der` lemmas: TLV round trip and exactness (§4).
3. `pki_time`: `utc_time(t)` exact; `parse_utc` exact. The round trip lemma
   `parse_utc (utc t) ≡ some t` (needed for validation completeness).
4. `pki_x509` writers: `encode_tbs`, the role models, `encode_cert`, `encode_cri`,
   `encode_csr`; `ski` through `rattle_sha2::sha384`; the size bound.
5. **Signed-span extraction** (first milestone): `split_cert` and `split_csr`, exact both ways.
6. Exact decoders `decode_cert`, `decode_csr` (re-encoding check), and the twin round trips
   `decode_cert (encode_cert (encode_tbs m) a s) ≡ some (m, a, s)` for well-formed `m`, which
   give **injectivity of `encode_tbs` on every field** as a corollary.
7. Structural checks: `check_csr_structure`, `check_path_structure` against `Csr.Accepts` and
   `Path.Valid`, with every error kind.
8. After the gate: `pki_api` with the log entries; **the issuance-to-validation round trip**
   (`validate_server` completeness for every chain from `prepare_intermediate`/`prepare_leaf` +
   `assemble` under the anchor's root, given the log's Verify entries are `ok`), proved from 3, 6
   and the structural lemmas; `verify_csr` completeness (no hidden refusal).

## 7. Milestones

| # | Milestone | Exit |
|---|---|---|
| M0 | Scaffold, pins, first build; fixture generator | `bazel build //spec` passes; `tests/gen_fixtures.py` writes OpenSSL fixtures |
| M1 | **Exact signed-span extraction, proved; offline mixed chain.** Writers (§6.1, 4), `split_cert`/`split_csr` (§6.5), driver | `bazel build //cli:pkicli` verdict; chain root(87)/intermediate(87)/leaf(65) from B's driver with pre-gate external signatures passes `openssl verify -x509_strict -purpose sslserver -verify_hostname example.test`, `openssl x509 -text` on each, `openssl req -verify` on B's CSR; OpenSSL's TBS for the same model equals B's byte for byte |
| M2 | Exact decoders, twin round trips, structural checks (§6.2, 3, 6, 7) | every negative fixture refused with its kind; OpenSSL-generated profile chain accepted structurally |
| M3 | **Gate passed:** `pki_api` over I1 (§6.8) | all I2 ensures proved; offline chain re-made with `sign_tbs_*`; validated by B's `validate_server` and by OpenSSL |
| M4 | Plants, claims table, Astra conformance review | §9 recorded; review dispositioned |

Time box for this session: 19:30 UTC. Target M0 and M1 today, M2 in part. Each milestone is
committed when proved.

## 8. Fixtures and differential plan

All generated on this host by OpenSSL 3.5.5 (version checked by each test) and Python's standard
library, under nice and the B slice. Keys come from **public, named fixture seeds**
(`openssl genpkey -algorithm ML-DSA-87 -pkeyopt hexseed:<SHAKE-256("rattle-pki fixture root")>`),
so every fixture is reproducible; live entropy is never recorded.

1. **The offline chain (M1).** `tests/offline_chain.py`: keys from seeds; driver writes the root,
   intermediate and leaf TBS for a fixed `t0` and run-id; OpenSSL signs each TBS raw; driver
   assembles; then `openssl x509 -text -noout` on each, `openssl verify -x509_strict -purpose
   sslserver -verify_hostname example.test -attime <t> -CAfile root -untrusted intermediate
   leaf`, and `openssl verify` refusing at `t0 + 86401` and for `-verify_hostname other.test`.
   The same for the bootstrap leaf with `cat.test`. Sizes are recorded.
2. **The CSR (M1).** Driver writes the CRI for the leaf key and `example.test`; OpenSSL signs it;
   driver assembles; `openssl req -verify -text`. The reverse: OpenSSL builds a profile CSR
   (`-subj ""`, `subjectAltName=critical,DNS:example.test`, no other extension) and the driver's
   `split_csr` and (M2) `decode_csr` accept it, with OpenSSL's CRI equal to B's.
3. **Encoder differential.** OpenSSL makes the same three certificates from a config that
   matches §3 (same order, explicit SKI/AKI hex from Python's `hashlib.sha384`, `-set_serial`,
   `-not_before`/`-not_after`): its TBS must equal B's byte for byte. This checks the encoder
   against an independent implementation, not only against B's twin.
4. **OpenSSL's default chain** (the Wave 0 recipe: 20-octet serials, SHA-1 SKIs, OpenSSL's
   extension order): its spans are extracted exactly (M1); its validation result is recorded
   (refused for extension order unless §13's request is declined, in which case the validator
   implements set semantics).
5. **Negative fixtures**, each mapped to its error kind: CSR for `other.test`; CSR with a flipped
   signature octet (post-gate `BadSignature`; pre-gate the span is still extracted); CSR with
   basicConstraints `cA TRUE` or keyUsage requested; CSR key equal to a prohibited key; CSR with
   a non-empty subject; CSR with parameters `05 00` in an AlgorithmIdentifier (RFC 9881 forbids
   them); non-minimal long-form length (`81 05`); trailing octet; truncated; expired chain
   (`now` after `na`, and before `nb`); wrong anchor key or name; wrong AKI; leaf subject
   non-empty; SAN not critical; SAN with two names; SAN name as prefix or suffix of expected;
   unknown critical and non-critical extension; three-certificate chain; root presented as
   intermediate (pathLen 1).
6. **Driver protocol tests** (CONVENTIONS.md): one request per line, hex in either case, status 2
   on malformed requests, 1 on I/O error.

## 9. Planted bugs

Each planted in a disposable worktree (never in a checkout a build is reading), in the
implementation and in the twin separately, recorded in `docs/PROOFS.md` as bug | where | caught by.

| Bug | Where | Expected to be caught by |
|---|---|---|
| signed span off by one (TBS end + 1, and start + 1) | `split_cert` | proof of `split_cert` ensures; tests (OpenSSL signature over B's span) |
| SAN compared as a prefix of `expected` | `check_path_structure` | proof (`Path.Valid` name equality); negative fixture |
| anchor signature skipped | `validate_server` (post-gate) | proof (log entry 0 in ensures) |
| CSR CA extension accepted (bc allowed in the extension request) | `check_csr_structure` | proof (`Csr.Accepts`); negative fixture |
| non-minimal long-form length accepted | `read_tlv` (implementation) and `Der.read_len` (twin) | proof (twin equation); twin plant by the exactness lemma and the `81 05` KAT |
| decision without its `ok` entry; entry for a different message, key, signature or purpose; entry from before the operation or another log | `verify_csr`, `validate_server`, `assemble` (post-gate) | proof |
| extension order swapped in the leaf writer | `encode_tbs` | proof; OpenSSL differential |
| SKI over the SPKI instead of the key | `ski` | proof; OpenSSL `-text` AKI/SKI comparison |
| UTCTime year pivot wrong (2050 written as `50`) | `utc_time` | proof; KAT |

## 10. Claims table (initial)

Every row starts **Open** and names its first goal and file. Statuses follow CONVENTIONS.md.
Crypto-boundary rows state O1 (the wrapper builds `specs.csr.cri_span der` / `tbs_span` itself;
the key is role-typed or the anchor's), O2 (each accepting decision implies an `ok` entry for
exactly those values appended in this operation's log) and O3 (H-MLDSA-*).

## 11. Risks

| Risk | Mitigation |
|---|---|
| Rattle proof effort exceeds the session | Writers and span extraction first; decoders by re-encoding so exactness is one check; long lemmas delegated; anything unproved stays **Open** with its goal named, never weakened |
| AnTT step limits on kernel evaluation of 7 KB certificates or SHA-384 | KATs over small models (names, extensions, SPKI headers, lengths); full certificates are checked by the OpenSSL differential, not by `refl` |
| The time round trip (`days_from_civil ∘ civil_from_days`) is laborious | Separate crate and worker; validation soundness does not need it (the parse is checked by re-encoding); only completeness does, and it stays Open until proved |
| The I1 gate slips | Everything up to M2 is independent of it; `pki_api` is written against the frozen I1 signatures and compiled only after the gate |
| OpenSSL behaviour differs from the twin (e.g. it refuses an empty subject with a critical SAN, or re-orders extensions) | Differential test 3 finds it; any OpenSSL limitation is recorded as a measured peer limitation, not a profile change |
| Parallel builds on one slice | All builds through `slice-lock 24-31`; one Bazel output base in this checkout and at most one worker worktree |

## 12. Delegation

Workers are Senior (Opus 5.5, high), hold the **Implementing** role, report to the B lead, never
commit to `main` of this repository themselves, and work in one shared worker worktree with its
own output base, each owning separate crate directories, through `slice-lock 24-31`.

| Worker | Piece | Stop line |
|---|---|---|
| W-time | `pki_time` and `spec/specs/Time.antt`: `utc_time`, `parse_utc`, exactness; the round trip lemma | no change outside `time/` and `Time.antt` |
| W-der | `pki_spec.Der` reader lemmas (round trip and exactness) and `pki_der::read_tlv` | no change outside `der/` and `Der.antt`; writer signatures as the lead fixed them |

The lead keeps the twin's X509/Csr/Path, the writers, span extraction, the driver, the fixtures
and every claim.

## 13. Interface and profile change requests (proposed, not applied)

1. **`prepare_root` and `prepare_intermediate` return `Result<PreparedCertificate, IssueError>`.**
   UTCTime cannot represent a time from 2050, so an infallible signature would need a `requires`
   on `now`; a `Result` with `IssueError::Validity` is the weaker burden on callers. Affects F
   (bootstrap).
2. **Extension order and EKU (PROFILE.md "Path validation", Deviations 3).** The validator
   accepts only the frozen extension order of §3, and an EKU of exactly `{serverAuth}`. Both are
   strictnesses within a private two-certificate profile. If declined, `Path.Valid` uses set
   semantics (each required OID exactly once, in any order), at extra proof cost.
3. **`TrustAnchor`.** I2 names `anchor.spki`, `anchor.key` and the anchor subject. B defines it
   as the root certificate's subject Name DER and its 2,592-octet key, built by
   `anchor_from_root(der)` from the bootstrap root through `decode_cert`, so that `anchor.spki`
   is the root's SPKI bytes.
