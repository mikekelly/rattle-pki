# Reproducing

How to rebuild rattle-pki and re-run its tests and planted bugs, and what a successful run
prints. The last recorded result, with the driver's hash at each revision, is in
[HANDOFF.md](HANDOFF.md).

## Checkouts

Only a sibling checkout of [Rattle](https://github.com/anthropics/rattle) at
`3237c1496bb7566637d2bacf51c67d8c984d4e56` is needed next to this repository, with its compiler
built, so that `MODULE.bazel`'s `../rattle/rattle` resolves:

```
some-directory/
  rattle/          the Rattle repository (its module is rattle/rattle; the compiler is rattle/rattle/build/rattle)
  rattle-pki/      this repository
```

Every other dependency is fetched by Bazel from its pinned GitHub commit (`git_override` in
`MODULE.bazel`):

| Dependency | Pin | Note |
|---|---|---|
| [rattle-sha2](https://github.com/mikekelly/rattle-sha2) | `917a2f28aa20026a19ffb1c5fb2e102ed3e6b0c3` | `main`, as rattle-jose and rattle-cat pin it. Until the roadmap round this repository pinned `c8a2f372` (the programme pin set); `917a2f2` adds one-shot SHA-256 and changes nothing of the SHA-384 used here |
| [rattle-http](https://github.com/mikekelly/rattle-http) `shared/` | `bfbd2d467a771b83264cb9a32ebc3b33198af12c` | the shared crate (`strip_prefix = "shared"`); `shared/` is unchanged since rattle-http `fbe939b` |
| [rattle-mldsa](https://github.com/mikekelly/rattle-mldsa) | `f36032f396461e2c6e6f765230f46ea36685694d` | through the shared crate, restated at the root |
| [rattle-sha3](https://github.com/mikekelly/rattle-sha3) | `74185faa48d67e42f3b32d1404e2fdb7fa183626` | through the shared crate, restated at the root |

The tests need Python 3 (standard library only) and OpenSSL 3.5.5 as `openssl` on `PATH`;
`tests/i1_chain.py` and `tests/offline_chain.py` check `openssl version` first.

## Commands

```sh
sha256sum ../rattle/rattle/build/rattle      # f33002fbf311d44a0c1d4df229dbcbed5bdb06e401a992fb12f615fdc35747e0
bazel build //...                             # the verdict: the proofs of every crate and the driver //cli:pkicli
for t in i1_chain offline_chain spans decode csr validate issue protocol; do python3 -I tests/$t.py; done
sha256sum bazel-bin/cli/pkicli                # the driver the tests ran
```

`bazel build //cli:pkicli` alone gives the driver's verdict, which covers every library it
links; `//...` also checks the ten library targets on their own. The tests drive
`bazel-bin/cli/pkicli`.

`tools/b` is an optional helper with the same arguments as `bazel`: it checks the compiler's
SHA-256 above and then runs Bazel, pinned to the CPUs in `RATTLE_CPUS` (a `taskset` CPU list)
through a sibling rattle-http's `tools/slice-lock` when that variable is set, and directly
otherwise. The planted-bug scripts call it.

An untracked `user.bazelrc` may hold settings for your machine, such as `--jobs`,
`--repository_cache` or `--disk_cache` (`.bazelrc` imports it if present).

## What a successful run prints

`bazel build //...` exits 0: AnTT has checked every crate's proofs and Rattle has given the
driver its verdict. Each test prints one `ok` line per check, then `0 failure(s)`, and exits 0.
The recorded counts (HANDOFF.md, "Last result"):

| Test | Checks |
|---|---|
| `i1_chain` | 23 |
| `offline_chain` | 21 |
| `spans` | 48 |
| `decode` | 38 |
| `csr` | 34 |
| `validate` | 79 |
| `issue` | 10 |
| `protocol` | 13 |
| total | 266 |

The driver's SHA-256 at each recorded revision is in HANDOFF.md.

## Planted bugs

`tools/replant.py` holds every planted bug of [PROOFS.md](PROOFS.md) as exact text
replacements, and re-runs them through `tools/plant.sh` in a disposable copy, which must sit
beside this checkout and carry the same `user.bazelrc`:

```sh
git clone -q . ../rattle-pki-plant && cp user.bazelrc ../rattle-pki-plant/
RATTLE_CPUS=<cpus> python3 -I tools/replant.py ../rattle-pki-plant [NAME-PREFIX ...]
```

For each plant the copy's file is changed, the crate's trial (`tools/b run TARGET.dev`) is run,
and the file is restored. The record (the exact diff and the trial's diagnostic) goes to this
checkout's `docs/plants/`, and one line per plant is printed with its verdict, `MISMATCH` when
that is not the expected one, and the first refusal line. `tools/plant.sh FILE TARGET OLD NEW
NAME [OLD2 NEW2 ...]` runs one plant by hand, in the same way; run it only in a disposable copy.
