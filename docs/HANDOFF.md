# Handoff (workstream B, PKI and issuance)

Session 1 on 20 December 2026, then the B-R4 fix round on 20–21 December. The claims table is
in `README.md`, the plan in `docs/PLAN.md` (revision 2), reviews and acknowledgements in
`docs/REVIEWS.md`, and planted bugs in `docs/PROOFS.md`, with exact records in `docs/plants/`.

## Layout and reproduction

The checkouts are siblings: `rattle-pki`, `rattle` (the compiler, `rattle/rattle`) and
`rattle-http` (the shared crate `shared/` and `tools/slice-lock`). `MODULE.bazel` and `tools/b`
name them relative to this checkout, so any parent directory works.

```sh
cd rattle-pki
tools/b build //cli:pkicli          # the verdict; tools/b = ../rattle-http/tools/slice-lock 24-31 + Bazel
python3 -I tests/i1_chain.py        # B's chain made through I1, verified by OpenSSL 3.5.5
python3 -I tests/offline_chain.py   # interim checkpoint (OpenSSL-signed) and the encoder differential
python3 -I tests/spans.py           # signed spans
python3 -I tests/csr.py             # verify_csr
python3 -I tests/decode.py          # the exact decoder (and TbsOut::sig_alg)
python3 -I tests/validate.py        # validate_server, the peer's accessors, mixed-fault kinds
python3 -I tests/issue.py           # the CA side of a finalize, with signature()
python3 -I tests/protocol.py        # the driver protocol
```

`offline_chain.py` and `i1_chain.py` check that `openssl version` is 3.5.5. The other tests use
the same `openssl` on PATH. Every test uses only Python's standard library. Run them under
`nice -n 19 taskset -c 24-31` on this host. Build only through `tools/b`.

## Last result: the final pins (B-R4 round)

- **Verdict.** `tools/b build` of all eleven targets (`//cli:pkicli` and the ten libraries) exits
  0. Built on 20 Dec at 22:55 UTC from a cold output base, in the disposable worktree
  `../rattle-pki-fix` at `1b15d58`, whose code is the code on `main` (every later commit changes
  documents only).
- **Driver.** `bazel-bin/cli/pkicli` SHA-256
  `7421ad10ca9b2c8338f2a3896e928d8d7b7d3575e9e06d115f92380e56f9bea2`.
- **Tests.** All 253 checks pass: `offline_chain` 21, `i1_chain` 19, `spans` 48, `csr` 34,
  `decode` 38, `validate` 70, `issue` 10, `protocol` 13.
- **Pins.** The final pins below.

## Final pins

- Rattle `3237c1496` (`../rattle/rattle`), compiler SHA-256 `f33002fb…47e0`, checked by `tools/b`.
- `rattle_sha2` `c8a2f372`, `rattle_mldsa` `f36032f3`, `rattle_sha3` `74185faa` (git_override,
  the programme pin set, CONVENTIONS.md).
- `rattle_http_shared` by `local_path_override` to `../rattle-http/shared`, as committed at
  rattle-http `fbe939b` (CR-3), with `shared/` clean.
- OpenSSL 3.5.5 (27 Jan 2026) for the tests.

## Historical results (not the final pins)

| When | rattle-pki | Shared crate | Driver SHA-256 | Checks |
|---|---|---|---|---|
| Session 1, B-R2 close | `e322acb` | the live `shared/` before `fbe939b` | `62160bf1…` | (then-current suites) |
| Session 1, end (B-R3 round) | `d582498` | the live `shared/` before `fbe939b` | `28805617ac59e174857c140d57e5c1623f48a84ffe5b53778102509f45852995` | 241 |
| B-CR9 | `ef67e27` | — | not recorded by B (approved as built, CR-5) | — |

## Output bases

The B-R4 round built in the disposable worktree `../rattle-pki-fix` (its own output base), which
was expunged and removed at the end of the round. The `rattle-pki` checkout's own base was
already gone when the round began; the next `tools/b build` there starts cold.

## First open obligation

A single round-trip theorem over the Rattle producers (the twin-level one is
`validate/lemmas/RoundTrip.antt`). Then I0 types (`DnsName`, `Public65`/`Public87`) at the API
surface (the DNS twins are proved equal, `dns/lemmas/Shared.antt`), and the other rows of
README's "Open" table.

## Profile and interface changes

B-CR1–B-CR8 were approved as built (CR-1), and B-CR9 too (CR-5); see rattle-http
`docs/WORKSTREAMS.md`. In the B-R4 round, the I2 text for preparation, assembly and binding (README
"Preparation and assembly as built") went to the orchestrator for INTERFACES.md. No public
signature changed: the `issue_by_*` contracts gained `ensures` clauses only.

## Next smallest useful claim

D2's integration: rattle-tls's client engine calls `validate_server` with the connection's own
log (its contract is the W0-D2-1 framing that D2 asked for) and uses the ValidationError →
alert map of PLAN-D2 §4.5.
