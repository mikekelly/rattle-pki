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
python3 -I tests/validate.py        # validate_server on B's and OpenSSL's chains (M3)
python3 -I tests/issue.py           # the CA side of a finalize with an OpenSSL CSR
python3 -I tests/protocol.py        # the driver protocol
```

`offline_chain.py` and `i1_chain.py` check `openssl version` = 3.5.5; the others use the same
`openssl` on PATH. Every test uses only Python's standard library. Run them under `nice -n 19 taskset -c 24-31` on this host.

Build only through `tools/b`: plain `slice-lock -- bazel` leaves the Bazel server holding the
slice lock after the command ends (rattle-http F-CR4).

## Last result (session 1)

`tools/b build //cli:pkicli` exits 0 at the commit that records this; driver
`bazel-bin/cli/pkicli` SHA-256 `62160bf1ee5e02a565f1dd446dd0b74ecffb84286068bf752e6061388dfc214d`
(at the commit after `b30ee13` that records this); every test passes (231 checks; `README.md` "Test counts").

## Pins and output bases

- Rattle `3237c1496` (`../rattle/rattle`), compiler SHA-256 `f33002fb…47e0`, checked by `tools/b`.
- `rattle_sha2` `c8a2f372`, `rattle_mldsa` `f36032f3`, `rattle_sha3` `74185faa` (git_override,
  the programme pin set).
- `rattle_http_shared` by `local_path_override` to `../rattle-http/shared`, built with
  rattle-http at `680b107` and `shared/` clean (code as at `e8a359b`, the F-I1-GATE revision).
- Output base: `~/code/rattle-pki` only (about 8 GB). The worker worktree's base was expunged
  and the worktree removed at the end of session 1; branches `workers` and `workers2` are fully
  merged.

## First open obligation

B-CR6: bind the signing key to the `IssuerInfo` a TBS was prepared under (add the issuer's public
key to `IssuerInfo`; require `k.public ≡ issuer.public` in `issue_by_*`), `x509/src/issue.rt` and
`pki/src/lib.rt`. Then: a single round-trip theorem over the Rattle producers (the twin-level one
is `validate/lemmas/RoundTrip.antt`); I0 types (`DnsName`, `Public65`/`Public87`) at the API
surface (the DNS twins are proved equal, `dns/lemmas/Shared.antt`); the remaining B-R2/B-R3 items
in `docs/REVIEWS.md`.

## Profile and interface change requests

B-CR1..B-CR8 in rattle-http `docs/WORKSTREAMS.md`: fallible `prepare_root`/`prepare_intermediate`
(1); D-X3/D-X4 deviations (2); the serial-padding editorial fix (3); `CsrError::LogFull` (4);
`assemble`'s spelling and the `issue_by_*` helpers (5); the issuer-key binding, corrected after
B-R3 (6); further accepted-input restrictions (7); CSR refusal meanings (8).

## Next smallest useful claim

D2's integration: `validate_server` called from rattle-tls's client engine with the connection's
own log (its contract is the W0-D2-1 framing D2 asked for), and the ValidationError → alert map of
PLAN-D2 §4.5.
