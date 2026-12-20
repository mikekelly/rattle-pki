# Handoff

Output bases (CONVENTIONS.md): `~/code/rattle-pki` and `~/code/rattle-pki-workers` (worker
worktree, branch `workers`). Expunge the second when the workers retire.

Build through `tools/b` (slice-lock 24-31 with the lock descriptor closed for the Bazel server;
plain `slice-lock -- bazel` leaves the server holding the slice lock after the command ends).
