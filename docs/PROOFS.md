# Proofs and planted bugs

Every bug below was planted as an exact text replacement, checked with the crate's trial
(`tools/b run //PKG:CRATE.dev`), and reverted. "Caught by proof" means the trial refused the
build (a goal the tactic could not prove, or a hand-written answer that no longer type-checks
because the claim is false). None was caught by neither. All are proof plants on the source; no
surrogate executable experiment is counted here (the executable is checked by the tests).

**Two kinds of record (B-R4 finding 13).**

- **Reproducible records** (the section "B-R4: reproducible records" at the end): made by
  `tools/plant.sh` in the disposable worktree `../rattle-pki-fix`, which no other build read.
  Each has a file in `docs/plants/` with the plant's exact diff against the committed source and
  the trial's refusal diagnostic. The mandatory plants of every earlier round were re-run this
  way at the B-R4 revision, so each has a record. Five of those runs are inconclusive, and their
  properties are shown only in the twin (see that section).
- **Session-1 history** (every other table): the outcome as observed then, in prose. The exact
  replacement and the diagnostic were not retained, except for the rows that name
  `tools/plant.sh`, whose verdict lines are quoted. Those plants were made in the `rattle-pki`
  checkout itself or in the worker worktree, before the rule that plants go only in a disposable
  worktree. No other build read the checkout during a plant, but that was not enforced.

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

Made on 20 Dec, 22:56–23:22 UTC, by `tools/plant.sh` in the disposable worktree
`../rattle-pki-fix` at `1b15d58`, which no other build read. Each row's file holds the exact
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
- **Not re-run in this round:** the session-1 rows that are not mandatory (above). They remain
  prose history.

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
