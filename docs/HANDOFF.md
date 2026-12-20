# Handoff (workstream B, PKI and issuance)

Session 1, 20 December 2026. The claims table is in `README.md`; the plan in `docs/PLAN.md`
(revision 2); reviews and acknowledgements in `docs/REVIEWS.md`; planted bugs in
`docs/PROOFS.md`.

## Reproduce the last result

```sh
cd ~/code/rattle-pki
tools/b build //cli:pkicli          # the verdict; tools/b = rattle-http slice-lock 24-31 + Bazel, lock fd closed for the server
python3 -I tests/i1_chain.py        # B's chain made through I1, verified by OpenSSL 3.5.5
python3 -I tests/offline_chain.py   # interim checkpoint (OpenSSL-signed) and the encoder differential
python3 -I tests/spans.py           # signed spans
python3 -I tests/csr.py             # verify_csr
python3 -I tests/decode.py          # the exact decoder
```

Every test checks `openssl version` = 3.5.5 where it uses OpenSSL and uses only Python's standard
library. Run them under `nice -n 19 taskset -c 24-31` on this host.

Build only through `tools/b`: plain `slice-lock -- bazel` leaves the Bazel server holding the
slice lock after the command ends (rattle-http F-CR4).

## Pins and output bases

- Rattle `3237c1496` (`../rattle/rattle`), compiler SHA-256 `f33002fb…47e0`, checked by `tools/b`.
- `rattle_sha2` `c8a2f372`, `rattle_mldsa` `f36032f3`, `rattle_sha3` `74185faa` (git_override,
  the programme pin set).
- `rattle_http_shared` by `local_path_override` to `../rattle-http/shared`, built with
  rattle-http at `680b107` and `shared/` clean (code as at `e8a359b`, the F-I1-GATE revision).
- Output bases: `~/code/rattle-pki` and the worker worktree `~/code/rattle-pki-workers`
  (branch `workers`). Expunge the worker one (`bazel clean --expunge` there, then
  `git worktree remove`) when the workers retire.

## First open obligation

`validate_server` (INTERFACES.md I2 with W0-D2-1 framing) on top of the path check
(`decode/src/lib.rt`: `models_check` is proved equal to `spec/specs/Path.antt`; `check_path` and
`validate_server` are next), then its completeness from `spec/lemmas/ChainOk.antt` `path-ok` (the
structural half, proved) and the two `verify_tbs` entries.

## Profile and interface change requests

B-CR1..B-CR5 in rattle-http `docs/WORKSTREAMS.md` (fallible `prepare_root`/`prepare_intermediate`;
D-X3/D-X4 deviations; the serial-padding editorial fix; `CsrError::LogFull`; `assemble`'s
spelling and the `issue_by_*` helpers).

## Next smallest useful claim

The programme's first milestone (M3): an OpenSSL-generated conforming chain accepted by B's
`validate_server`, and the signature-dependent refusals (§8.5 part B).
