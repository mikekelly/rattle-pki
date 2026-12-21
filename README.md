# rattle-pki

Strict DER, X.509 v3 certificates and PKCS#10 certificate requests for one small profile, with
machine-checked proofs. It writes and reads exactly the certificates and CSRs of a two-certificate
ML-DSA chain: an ML-DSA-87 root and intermediate, and ML-DSA-65 leaves and CSRs (RFC 9881, over
X.690, RFC 5280 and RFC 2986). It decodes them exactly, validates a server's path against a trust
anchor, verifies CSRs, and issues the certificates.

It is written in [Rattle](https://github.com/anthropics/rattle), a Rust dialect whose programs
carry machine-checked proofs, checked by its proof assistant AnTT. Nothing is ported: every
function and every specification ("twin") was written here from the standards and from the
profile and interfaces of the [rattle-http](https://github.com/mikekelly/rattle-http) programme,
whose workstream B (PKI and issuance) this repository is ([docs/PORTING.md](docs/PORTING.md)).

**Status.** Research code. It has not been audited, constant time is not proved, and secrets are
not erased. Read the [claims](docs/CLAIMS.md) and
[what is not claimed](docs/CLAIMS.md#what-is-not-claimed) before relying on it.

## At a glance

- **Proved:** the DER reader and writers, the certificate and CSR writers, the signed-span
  splitter and the certificate decoder are exact against their twins, in both directions: what
  decodes re-encodes to the same octets, and a well-formed model's encoding decodes to that model.
- **Proved:** `check_path` is two-sided against the twin's path check for arbitrary input, with
  the refusal kinds in a fixed order. The kind reported for a certificate the decoder refuses is
  shape-based, not a full diagnosis.
- **Proved:** issuer binding in `issue_by_root` and `issue_by_intermediate`, two-sided:
  `Err(Binding)` exactly when the preparation's issuer key or role does not match the signing
  key, and then nothing is signed and the log is unchanged. `assemble` proves the key half by its
  precondition; the role is checked only by `issue_by_*`.
- **Proved:** the round trip over the Rattle producers, as one theorem (`round-trip-producers`):
  for the chain that the preparers and `issue_by_*` make, under the anchor that `anchor_from_root`
  takes from the root they make, for the leaf's name, at any time inside both validities and with
  room in the log, `validate_server` returns `Ok` exactly when its two Verify entries are `ok`, and
  those entries are over exactly the keys, TBS octets and signatures that the two Sign entries
  recorded. No structural refusal can occur. Whether an honest signature verifies (ML-DSA
  correctness) is not claimed.
- **Proved, given H-WRAP-VERIFY and H-MLDSA-VERIFY:** `validate_server` and `verify_csr`, for calls
  that return (they are `#[partial]`, as the I1 wrappers are). Their log framing (which entries are appended on each return path) is proved unconditionally; that an
  `ok` entry is the primitive's own result, and that this is FIPS 204 acceptance, rests on those
  named hypotheses.
- **Proved, given H-WRAP-SIGN and H-MLDSA-SIGN:** `issue_by_*` and `build_csr`, in the same way,
  for calls that return.
- **Tested only:** interoperation with OpenSSL 3.5.5. OpenSSL verifies the chain and CSR that the
  proved driver makes, builds the same TBS and CRI octets, and its own chains pass
  `validate_server`: 266 checks in eight suites.
- **Open:** I0 types (`DnsName`, `Public65`/`Public87`) at the API surface, prepared as one
  coordinated step with rattle-tls and rattle-cat; termination of the five partial functions; and
  the other rows of the ["Open"](docs/CLAIMS.md#open) table.

The exact statements, premises and files are in [docs/CLAIMS.md](docs/CLAIMS.md).

## Quick start

You need an x86-64 Linux host, [Bazelisk](https://github.com/bazelbuild/bazelisk) as `bazel`,
Python 3, and OpenSSL 3.5.5 as `openssl` on `PATH` for the tests.

Rattle publishes no binaries, so build its compiler from source. Clone
[anthropics/rattle](https://github.com/anthropics/rattle) next to this repository, as `../rattle`,
check out commit `3237c1496bb7566637d2bacf51c67d8c984d4e56`, and follow its
[README](https://github.com/anthropics/rattle/blob/3237c1496bb7566637d2bacf51c67d8c984d4e56/rattle/README.md).
The compiler used for the recorded results, `../rattle/rattle/build/rattle`, has SHA-256
`f33002fbf311d44a0c1d4df229dbcbed5bdb06e401a992fb12f615fdc35747e0`. Every other dependency, the
rattle-http shared crate included, is fetched by Bazel from its pinned GitHub commit.

```sh
bazel build //cli:pkicli      # exit 0: the proofs of the driver and of every library it links check
bazel build //...             # the same, for every target
```

Then run the tests, which drive `bazel-bin/cli/pkicli` and compare it with OpenSSL:

```sh
python3 -I tests/i1_chain.py        # the chain made through the signing interface, verified by OpenSSL
python3 -I tests/offline_chain.py   # OpenSSL builds the same TBS and CRI octets
python3 -I tests/spans.py           # signed spans against OpenSSL's signature checks
python3 -I tests/decode.py          # the exact decoder
python3 -I tests/csr.py             # verify_csr
python3 -I tests/validate.py        # validate_server on this repository's and OpenSSL's chains
python3 -I tests/issue.py           # the CA side of issuing a leaf from a CSR
python3 -I tests/protocol.py        # the driver protocol
```

Each test prints one `ok` line per check, then `0 failure(s)`, and exits 0. `i1_chain.py` and
`offline_chain.py` first check that `openssl version` is 3.5.5. The tests use only Python's
standard library.

`tools/b` is an optional helper: it checks the compiler's SHA-256 and then runs Bazel with the
arguments it is given and, if the environment variable `RATTLE_CPUS` holds a `taskset` CPU list,
runs it through `tools/slice-lock` of a sibling rattle-http checkout, pinned to those CPUs.

## Using it

The libraries are Bazel targets for other Rattle programs (`//validate`, `//csr`, `//pki` and the
others under [Layout](#layout)). To try the functions by hand, use the proved driver: one request
per line, one answer per line, octet strings in hex. The whole protocol is described at the top
of [cli/src/main.rt](cli/src/main.rt).

```sh
$ printf 'canonical example.test\ncanonical EXAMPLE.test\nutc 0\n' | bazel-bin/cli/pkicli
valid
invalid
3730303130313030303030305a
```

`chain T0 RUN DNS` makes a whole fixture chain (root, intermediate, leaves and a CSR, from public
seeds), and `validate ROOT LEAF INT NAME NOW` answers `valid` or the refusal's kind.

## Layout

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

I0, I1 and I2 are the interfaces of rattle-http's `INTERFACES.md`: I1 is the shared crate's
`CryptoLog` signing and verification wrappers, and I2 is the PKI interface that this repository
provides over them. The profile is the "PKI profile" of rattle-http's `PROFILE.md`.

## Documentation

| Document | What it holds |
|---|---|
| [docs/CLAIMS.md](docs/CLAIMS.md) | The full claims table with statuses, hypotheses and files; the [refusal order and premises of each preparation and assembly function](docs/CLAIMS.md#preparation-and-assembly-as-built-per-function); [open obligations](docs/CLAIMS.md#open); [test counts](docs/CLAIMS.md#test-counts); [what is not claimed](docs/CLAIMS.md#what-is-not-claimed) |
| [docs/PROOFS.md](docs/PROOFS.md) | Planted bugs and how each was caught; every one is rerunnable (`tools/replant.py`), with its exact diff and diagnostic in [docs/plants/](docs/plants/) |
| [docs/HANDOFF.md](docs/HANDOFF.md) | The last recorded result (driver SHA-256, pins, test counts), historical hashes, the next obligations, and the prepared I0 change |
| [docs/REPRODUCING.md](docs/REPRODUCING.md) | How to rebuild, test and re-run every planted bug, with the pins and the expected counts |
| [docs/REVIEWS.md](docs/REVIEWS.md) | The independent reviews by Astra 6.3 (B-R1 to B-R4), their verdicts, and the disposition of every finding |
| [docs/SPEC-REVIEW.md](docs/SPEC-REVIEW.md) | The twins read against the standards, with each narrowing listed |
| [docs/PLAN.md](docs/PLAN.md) | The design plan (revision 2), historical: its milestones are all met, and its claims rows, file names and change requests are superseded |
| [docs/PORTING.md](docs/PORTING.md), [SOURCES.md](SOURCES.md) | Where the code came from, and the references read |
| [testdata/SOURCES.md](testdata/SOURCES.md) | How the fixture chains were made |

## Related projects

- [rattle-crypto](https://github.com/mikekelly/rattle-crypto): the index of the Rattle
  cryptography and protocol repositories.
- [rattle-http](https://github.com/mikekelly/rattle-http): the hub of the programme this
  repository belongs to. It holds the profile, interfaces, theorem and conventions, and the shared
  crate (role-typed ML-DSA keys and the `CryptoLog`) that this repository builds on.
- Dependencies: [rattle-sha2](https://github.com/mikekelly/rattle-sha2) (SHA-384, for key
  identifiers), and [rattle-mldsa](https://github.com/mikekelly/rattle-mldsa) and
  [rattle-sha3](https://github.com/mikekelly/rattle-sha3) (through the shared crate).
- Users: [rattle-tls](https://github.com/mikekelly/rattle-tls) (its client engine is to call
  `validate_server`) and [rattle-cat](https://github.com/mikekelly/rattle-cat) (the CA and
  enrolment drivers). The programme's other repositories are
  [rattle-jose](https://github.com/mikekelly/rattle-jose) and
  [rattle-http1](https://github.com/mikekelly/rattle-http1).

## License

MIT: [LICENSE](LICENSE). [NOTICE](NOTICE) lists the material taken from other projects and its
terms: Rattle's build settings (Apache 2.0, [third_party/rattle/](third_party/rattle/)) and
driver text from rattle-p384 (MIT).
