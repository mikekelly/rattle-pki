# Test data sources

## `chain1/` (generated here, 20 Dec 2026, by `tests/offline_chain.py --keep`)

Written by rattle-pki's proved driver (`bazel-bin/cli/pkicli`, commit noted in docs/PROOFS.md)
and OpenSSL 3.5.5 (`OpenSSL 3.5.5 27 Jan 2026`) on this host. Keys are ML-DSA key pairs from
the **public** fixture seeds `SHAKE-256("rattle-pki fixture " ‖ role)[0:32]` for the roles
`root`, `int` (ML-DSA-87), `leaf`, `boot` (ML-DSA-65); signatures are OpenSSL's deterministic
ML-DSA (`-pkeyopt deterministic:1`, empty context) over the exact TBS/CRI octets the driver
wrote (pre-I1 external signer). Run-id `0123456789abcdef`, t0 = 2026-12-20T12:00:00Z.

| File | What |
|---|---|
| `root.der`, `int.der`, `leaf.der`, `boot.der` | B's root, intermediate, `example.test` leaf (serial 2), `cat.test` bootstrap leaf (serial 1) |
| `csr.der` | B's CSR for `example.test` (critical SAN), signed by the `leaf` key |
| `o-root.der`, `o-int.der`, `o-leaf.der` | OpenSSL's own certificates from a configuration matching docs/PLAN.md §3; their TBS octets equal B's |
| `o-csr.der` | OpenSSL's own CSR (`-subj /`, `subjectAltName=critical,DNS:example.test`); its CRI equals B's |
