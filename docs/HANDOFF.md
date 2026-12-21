# Handoff (workstream B, PKI and issuance)

Session 1 on 20 December 2026, then the B-R4 fix round on 20–21 December, then the roadmap
round on 21 December (items 1, 3, 4 and 14 of the programme roadmap, on branch `roadmap`; not
published). The claims table is in `docs/CLAIMS.md`, the plan in `docs/PLAN.md` (revision 2,
historical), reviews and acknowledgements in `docs/REVIEWS.md`, and planted bugs in
`docs/PROOFS.md`, with exact records in `docs/plants/`.

## Layout and reproduction

The checkouts are siblings: `rattle-pki` and `rattle` (the compiler, `rattle/rattle`).
`MODULE.bazel` and `tools/b` name the sibling relative to this checkout, so any parent directory
works. Every other dependency, rattle-http's shared crate included, is fetched by Bazel from its
pinned GitHub commit (`git_override`). The commands, the pins and what a successful run prints
are in [REPRODUCING.md](REPRODUCING.md).

## Last result: the roadmap round (21 Dec)

- **Verdict.** `bazel build //...` (the driver `//cli:pkicli`, the ten libraries and their
  trials) exits 0 at the commit that records this result (its code is the code of the roadmap
  round's last commit), built through the slice lock with the shared disk cache.
- **Driver.** `bazel-bin/cli/pkicli` SHA-256
  `927e9bab1be9861703a69cb11c4c34b965899260e043c116f129953a59aaf528`.
- **Tests.** All 266 checks pass against OpenSSL 3.5.5: `i1_chain` 23, `offline_chain` 21,
  `spans` 48, `decode` 38, `csr` 34, `validate` 79, `issue` 10, `protocol` 13. New in this
  round: the 253-octet-name chain and its 5,617-octet CSR through the driver (`i1_chain` +4), and
  both SAN directions with canonical names (`validate` +9).
- **Planted bugs.** `tools/replant.py` re-ran every plant of `docs/PROOFS.md` in a disposable
  copy at `922d24d` (three plants re-run or added later, the last at `b802a37`): 111 plants, 106
  caught by proof, 2 by the checker (the linearity rows, as intended), and 3 inconclusive plain
  removals, each with a name-stable version caught by
  proof (`docs/PROOFS.md`, "Roadmap round").
- **Pins.** Below.

## Pins (the roadmap round)

- Rattle `3237c1496` (`../rattle/rattle`), compiler SHA-256 `f33002fb…47e0`.
- `rattle_sha2` `917a2f28` (rattle-sha2's `main`, as rattle-jose and rattle-cat pin it; it was
  `c8a2f372`, the programme pin set, until this round: `917a2f2` only adds one-shot SHA-256, and
  the SHA-384 code, twin and contract used here are unchanged). Moving it changed the driver's
  hash from `7421ad10…` to `927e9bab1be9861703a69cb11c4c34b965899260e043c116f129953a59aaf528`
  (`e4662e1`, all 253 checks then passing); the round's later changes are to contracts, proofs,
  tests and documents, and left it unchanged.
- `rattle_http_shared` `bfbd2d46` (rattle-http on GitHub, `strip_prefix = "shared"`), whose
  `shared/` is unchanged since rattle-http `fbe939b` (CR-3).
- `rattle_mldsa` `f36032f3`, `rattle_sha3` `74185faa`, restated at the root (the programme pin
  set, CONVENTIONS.md).
- All by `git_override` (a `local_path_override` only for Rattle itself). OpenSSL 3.5.5 (27 Jan
  2026) for the tests.

## Earlier results

- **The final pins of the B-R4 round.** `tools/b build` of all eleven targets exited 0 on 20 Dec
  at 22:55 UTC from a cold output base, in a disposable worktree at `1b15d58`, whose code is the
  code of every later commit up to `3806e5d`. Driver SHA-256
  `7421ad10ca9b2c8338f2a3896e928d8d7b7d3575e9e06d115f92380e56f9bea2`; all 253 checks passed
  (`offline_chain` 21, `i1_chain` 19, `spans` 48, `csr` 34, `decode` 38, `validate` 70, `issue`
  10, `protocol` 13). Pins: `rattle_sha2` `c8a2f372`, `rattle_mldsa` `f36032f3`, `rattle_sha3`
  `74185faa` by `git_override`, and the shared crate by `local_path_override` to
  `../rattle-http/shared`, as committed at rattle-http `fbe939b`, with `shared/` clean.
- **At the GitHub pins (publication, `3806e5d`, 21 Dec 00:16 UTC).** The shared crate moved to
  `git_override` at rattle-http `bfbd2d4` (`strip_prefix = "shared"`), the other pins unchanged.
  The driver's SHA-256 was unchanged, `7421ad10…`, and all eight suites (253 checks) passed. (This
  was recorded only in `3806e5d`'s commit message until this round.)
- **B-CR9's driver, recorded in the roadmap round.** B-CR9 was approved as built at `ef67e27`
  without a recorded driver hash. Rebuilt on 21 Dec from `ef67e27`'s sources with `3806e5d`'s
  `MODULE.bazel` (the GitHub pins: shared `bfbd2d4`, whose `shared/` is `fbe939b`'s; `rattle_sha2`
  `c8a2f372`), in a disposable clone: `bazel build //cli:pkicli` exits 0, driver SHA-256
  `7d6686617edc93966fff4736d79477e64efc9406bdc4a14734bfd6e81824ec31`, and `ef67e27`'s own eight
  suites pass (241 checks). As a control, `3806e5d` rebuilt the same way gives `7421ad10…`, the
  recorded hash, so the build is reproducible across the two pin forms.

| When | rattle-pki | Shared crate | Driver SHA-256 | Checks |
|---|---|---|---|---|
| Session 1, B-R2 close | `e322acb` | the live `shared/` before `fbe939b` | `62160bf1…` | (then-current suites) |
| Session 1, end (B-R3 round) | `d582498` | the live `shared/` before `fbe939b` | `28805617ac59e174857c140d57e5c1623f48a84ffe5b53778102509f45852995` | 241 |
| B-CR9 | `ef67e27` | `fbe939b`'s `shared/` | `7d6686617edc93966fff4736d79477e64efc9406bdc4a14734bfd6e81824ec31` (rebuilt in the roadmap round, below) | 241 |
| B-R4 final pins | `1b15d58` | `fbe939b` (local) | `7421ad10ca9b2c8338f2a3896e928d8d7b7d3575e9e06d115f92380e56f9bea2` | 253 |
| Publication | `3806e5d` | `bfbd2d4` (GitHub) | `7421ad10…` (unchanged) | 253 |
| Roadmap: `rattle_sha2` `917a2f2` | `e4662e1` | `bfbd2d4` | `927e9bab1be9861703a69cb11c4c34b965899260e043c116f129953a59aaf528` | 253 |
| Roadmap round, last | this record's commit | `bfbd2d4` | `927e9bab1be9861703a69cb11c4c34b965899260e043c116f129953a59aaf528` | 266 |

## Open obligations

The round trip over the Rattle producers is now one theorem (`round-trip-producers`,
`validate/lemmas/RoundTrip.antt`). What remains open, in the order it would pay off:

1. **I0 types at the API surface** (`DnsName`, `Public65`/`Public87` in place of bytes). It
   changes public signatures that rattle-tls and rattle-cat consume, so it is prepared below for
   one coordinated step, not applied.
2. **Termination of the I1 wrappers** (rattle-http's shared crate): it would let
   `validate_server`, `verify_csr`, `build_csr`, `issue_by_root` and `issue_by_intermediate` drop
   "for calls that return".
3. **Operation-level provenance of log entries** (the log's recorded id; entries not from another
   operation): the caller's, as `PeerOk`'s comment states.
4. **The intermediate's AKI against the anchor**: analysed below; it changes the twin, the
   accepted set and I2, so it is a profile decision.

### Prepared, not applied: I0 types at the API surface

The proposed signatures (only argument and result types change; each I0 type's model is its
octets, `List ℕ`, so every `ensures` keeps its meaning, and only the conversions in the callers
and the step names that hand proofs cite change):

```rust
// pki_x509::issue
pub fn prepare_root(run: &[u8; 16], serial: SerialAlloc, t0: u64, key: &Public87) -> Result<PreparedCertificate, IssueError>
pub fn root_info(id: u64, run: &[u8; 16], t0: u64, key: &Public87) -> IssuerInfo
pub fn int_info(id: u64, run: &[u8; 16], root: &IssuerInfo, now: u64, key: &Public87) -> IssuerInfo
pub fn prepare_intermediate(root: &IssuerInfo, run: &[u8; 16], serial: SerialAlloc, now: u64, key: &Public87) -> Result<PreparedCertificate, IssueError>
pub fn prepare_leaf_tbs(issuer: &IssuerInfo, serial: SerialAlloc, now: u64, key: &Public65, dns: &DnsName) -> Result<PreparedCertificate, IssueError>
    // `requires dns_length` and the `Name` refusal become vacuous (a DnsName is canonical)
pub fn bootstrap_prepare(ids: &mut IssuerIds, run: &[u8; 16], t0: u64, root_key: &Public87, int_key: &Public87, boot_key: &Public65) -> Result<Bootstrap, IssueError>
impl IssuerInfo { pub fn public(&self) -> &Public87 }
impl PreparedCertificate { pub fn issuer_public(&self) -> &Public87 }
// pki_x509 (writers)
pub fn root_tbs(run: &[u8; 16], serial: u64, t0: u64, key: &Public87) -> Vec<u8>
pub fn int_tbs(root_name: &[u8], root_id: &[u8], root_nb: u64, root_na: u64, run: &[u8; 16], serial: u64, now: u64, key: &Public87) -> Vec<u8>
pub fn leaf_tbs(int_name: &[u8], int_id: &[u8], int_nb: u64, int_na: u64, serial: u64, now: u64, key: &Public65, dns: &DnsName) -> Vec<u8>
pub fn encode_cri(key: &Public65, critical: bool, dns: &DnsName) -> Vec<u8>
pub fn ski(key: &Public87) -> Vec<u8>
// pki_csr
pub fn check_csr(der: &[u8], order_name: &DnsName, prohibited: &[Vec<u8>]) -> Result<(usize, usize, usize, usize), CsrError>
pub fn verify_csr(log: &mut CryptoLog, der: &[u8], order_name: &DnsName, prohibited: &[Vec<u8>]) -> Result<VerifiedCsr, CsrRefusal>
impl VerifiedCsr { pub fn public(&self) -> &Public65; pub fn name(&self) -> &DnsName }
    // `prohibited` stays octet strings: it mixes ML-DSA-65 and -87 keys, and I0 has no KeySet
// pki_api
pub fn build_csr(log: &mut CryptoLog, k: &TlsLeafKey, dns: &DnsName, rnd: Rnd32) -> Result<Vec<u8>, BuildError>
    // `BuildError::Name` is then never returned; keep or remove it in the same step
// pki_validate
pub fn validate_server(log: &mut CryptoLog, anchor: &TrustAnchor, chain: &[Vec<u8>], expected: &DnsName, now: u64) -> Result<ValidatedPeer, ValidationError>
impl ValidatedPeer { pub fn identity(&self) -> &DnsName }
```

The run-id could become the local `RunId` in the same step; it is not an I0 type. `assemble`,
`issue_by_*`, `prepare_leaf`, `check_enrolled`, `anchor_from_root` and `ValidatedPeer::leaf_public`
already take or return typed keys. The shared `DnsName` has only `to_vec()`, so the writers would
copy its octets once.

The call sites that change (rattle-tls `f4ff745`, rattle-cat `3f9a28c`; both pin rattle-pki at
`3806e5d`; rattle-cat also pins rattle-tls `0bb89a1`):

| Repository | Function | Call sites | What the caller holds now |
|---|---|---|---|
| rattle-tls | `validate_server` | `tls/hscrypto/src/lib.rt:350` (`validate_peer`), from `tls/engine/src/lib.rt:1323` | `ClientConfig.expected: Vec<u8>`, checked with `is_canonical` (`engine/src/lib.rt:228-242`); a `DnsName` from `dns_name` instead. Proofs: `tls/engine/proofs/Lib.antt:184-197, 636-660` cite `as_slice-in-AwaitCertificate` |
| rattle-cat | `bootstrap_prepare` | `app/signer/src/lib.rt:412`; `app/client/src/tests.rt:130-131` | `to_bytes()` arrays of the role keys' `public_key()`; pass the `Public87`/`Public65` instead. Proofs: `app/signer/proofs/Lib.antt:95-97` (`to_bytes-root_pub`, `-int_pub`, `-leaf_pub`) |
| rattle-cat | `prepare_leaf_tbs` | `app/dispatch/src/lib.rt:728` (`burn`); `app/client/src/tests.rt:91` | `burn` passes a zero key and the empty name `b""` to consume a serial (refused at `now = 0`): it needs a real `DnsName` and `Public65::from_bytes`, a redesign rather than a type change |
| rattle-cat | `pki_x509::leaf_tbs` | `app/signer/src/lib.rt:182` (`prepared_for`) | A's `Tbs.public: Vec<u8>` and `Tbs.names: Vec<Vec<u8>>`; conversions with their proofs. Proofs: `app/signer/proofs/Lib.antt:40-60` (`as_slice-dns`, `key_array-key`) |
| rattle-cat | `IssuerInfo::public` | `app/signer/check/src/main.rt:160-161` | copied into the `Vec<Vec<u8>>` of prohibited keys; `to_vec()` instead |
| rattle-cat | `verify_csr` | `app/dispatch/src/lib.rt:1249`; `app/signer/check/src/main.rt:165` | `name: Vec<u8>` from A's `Order.names`; a `[u8; 12]` literal. Proofs: `app/dispatch/proofs/Lib.antt:89, 280-286, 314-317` (`verify_csr.ensures.*`, `as_slice-in-Some-4/5/6`) |
| rattle-cat | `VerifiedCsr::name`, `::public` | `app/dispatch/src/lib.rt:360-361`; `app/signer/check/src/main.rt:185-186` | copied into A's `Csr { public: Vec<u8>, names: Vec<Vec<u8>> }`; `to_vec()` instead |
| rattle-cat | `build_csr` | `app/client/src/lib.rt:508`; `app/signer/check/src/main.rt:154`; `app/memrun/src/main.rs:833` | the constant `EXAMPLE_TEST: &[u8]`; a `[u8; 12]`; an untrusted command word in `memrun`, which must then go through `dns_name` first (today `build_csr` refuses it with `Name`) |
| rattle-cat | `validate_server` | `app/client/src/lib.rt:1240`; `app/client/src/tests.rt:169`; `app/memrun/src/main.rs:479, 791` | byte literals (`EXAMPLE_TEST`, `b"cat.test"`, `b"example.test"`). Proofs: `app/client/proofs/Lib.antt:48-73` |
| rattle-cat | `ValidatedPeer::identity` | `app/client/src/lib.rt:585`; `app/https/net/src/lib.rs:411` | compared with `CAT_TEST` and printed as evidence; `to_vec()` instead |

No rattle-tls or rattle-cat code calls `prepare_root`, `root_info`, `int_info`,
`prepare_intermediate`, `encode_cri`, `ski`, `check_csr`, `PreparedCertificate::issuer_public`,
`assemble` or `pki_dns`. The specs that name the contracts (`tls/engine/specs/Lib.antt`,
`app/client/specs/Model.antt`, `app/signer/specs/Lib.antt` and others) keep their meaning,
since the models are unchanged. The order is: rattle-pki (with its driver and tests), then
rattle-tls re-pinned, then rattle-cat re-pinned to both.

### Analysed, not applied: the intermediate's AKI against the anchor

- **What the profile requires.** rattle-http `PROFILE.md` (revision 7) has the intermediate
  carry `SKI, AKI(keyid)` (its certificates table), and its path validation asks only that the
  intermediate's issuer be byte-equal to the anchor subject and its signature verify under the
  anchor key; the anchor is "a subject Name and an ML-DSA-87 key". INTERFACES.md I2's
  `specs.path.Valid` compares the leaf's AKI with the intermediate's SKI and nothing about the
  intermediate's AKI. RFC 5280 §6.1 does not use the AKI in path validation either. So the
  comparison is not required; it is a hardening.
- **Which chains would still validate**, measured on this repository's chains and on a fresh
  OpenSSL 3.5.5 default-recipe chain (`subjectKeyIdentifier=hash`, `keyid:always`): the
  intermediate's AKI equals the root certificate's SKI extension in every one of them; it equals
  `ski` of the anchor key (RFC 7093 method 2, SHA-384) in B's chains (`chain2`, `chain1`) and in
  the OpenSSL conforming chain (`chain1/o-*`), but **not** in OpenSSL's default recipe, whose
  identifiers are SHA-1 of the key. A comparison against method 2 would refuse the
  default-recipe chain that `tests/validate.py` now expects to be `valid` (the M3 milestone
  check); a comparison against the root certificate's own SKI keeps all of them.
- **The change it would be.** The anchor would carry the root's SKI (`TrustAnchor` gains the
  root certificate's SKI value from `anchor_from_root`; the twin's `Anchor` and `root_anchor`
  gain it; `PeerOk` and the `check`/`e0` vocabulary take a four-field anchor); the twin's
  `models_check` adds `same (aki_of i) a.key_id` to the anchor link, refused as `WrongAnchor`
  (kind 5, `unknown_ca`), after the Name comparison; `pki_decode::check_path` takes the anchor's
  key identifier; the round-trip lemmas gain the fact that `prepare_intermediate` writes
  `aki_ext root.key_id`, which is the root's SKI (true by `root_info` and `root_model`). The
  validator would then refuse an intermediate whose AKI names another key even when the anchor
  key's signature verifies (B-CR6's case), which `issue_by_*`'s binding already prevents on the
  issuing side. It changes I2's `specs.path.Valid` (a frozen document), the accepted set, the
  `check` and `Framed` signatures that rattle-tls and rattle-cat cite, and SPEC-REVIEW's
  narrowing note.

## Profile and interface changes

B-CR1–B-CR8 were approved as built (CR-1), and B-CR9 too (CR-5); see rattle-http
`docs/WORKSTREAMS.md`. In the B-R4 round, the I2 text for preparation, assembly and binding
(`docs/CLAIMS.md`, "Preparation and assembly as built") went to the orchestrator for
INTERFACES.md. No public signature changed in the B-R4 round or in the roadmap round. The
roadmap round strengthened contracts only: the preparers' `serial8`, `assemble`'s `bound`
precondition (its only callers are `issue_by_*`; neither rattle-tls nor rattle-cat calls it) and
`keyed`, and `assemble` and the `IssuedCertificate` accessors marked total. Moving `rattle_sha2`
off the programme pin set is a change to CONVENTIONS.md's pin set, proposed to the orchestrator.

## Next smallest useful claim

D2's integration: rattle-tls's client engine calls `validate_server` with the connection's own
log (its contract is the W0-D2-1 framing that D2 asked for) and uses the ValidationError →
alert map of PLAN-D2 §4.5. With `round-trip-producers`, rattle-cat can now cite one theorem for
"the CA's chain is accepted by the client's validator exactly when its two Verify entries are
`ok`".
