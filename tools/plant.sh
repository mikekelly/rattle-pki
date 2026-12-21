#!/usr/bin/env bash
# tools/plant.sh FILE TARGET OLD NEW NAME [OLD2 NEW2 ...]: plant one bug as exact text
# replacements in FILE (each OLD must occur exactly once when its turn comes; further pairs let
# one bug change two places, such as a call and a planted helper beside it), run the target's
# trial (`tools/b run TARGET.dev`), restore the file from git, and report one line: NAME, the
# file, and how the build answered:
#   caught-by-proof   the trial printed a Rattle/AnTT refusal (an open goal, a hand proof that
#                     no longer checks, a type mismatch in a proof, including AnTT's "expected
#                     type …, but this has type …");
#   caught-by-checker the compiler refused the code itself (linearity, types, privacy);
#   NOT-CAUGHT        the trial passed;
#   INCONCLUSIVE      a timeout (exit 124), a signal, a Bazel analysis/loading/server or slice
#                     lock failure (checked first), or anything else: never counted as a catch.
#                     A refusal only because a hand proof names a fact or a goal that the plant
#                     removed (`has no field`, `has no …-goal`) is INCONCLUSIVE: it does not show
#                     that the property is used.
# The first refusal line is printed after the verdict. Each run also writes a record,
# docs/plants/NAME-SLUG.txt (or under $PLANT_RECORDS): the target, the verdict, the exact diff of
# the plant against the committed file, and the trial's refusal diagnostic (its first 40 `error`
# lines with their context), so that every outcome can be reproduced and re-read (B-R4 finding
# 13). Run only in a disposable worktree that no other build reads (CONVENTIONS.md, "Planting
# bugs").
set -uo pipefail
cd "$(dirname "$0")/.."
file="$1"; target="$2"; old="$3"; new="$4"; name="$5"
shift 5
git diff --quiet -- "$file" || { echo "plant: $file has local changes" >&2; exit 2; }
python3 -I -c '
import sys
p, pairs = sys.argv[1], sys.argv[2:]
assert len(pairs) % 2 == 0, "replacements come in OLD NEW pairs"
s = open(p).read()
for o, n in zip(pairs[0::2], pairs[1::2]):
    assert s.count(o) == 1, "old text must occur once: " + o[:60]
    s = s.replace(o, n)
open(p, "w").write(s)' "$file" "$old" "$new" "$@" || { git checkout -- "$file"; exit 2; }
out=$(timeout 1200 tools/b run "$target.dev" 2>&1); code=$?
diff=$(git diff -- "$file")
git checkout -- "$file"
first=$(echo "$out" | grep -E '^error' | head -1 | cut -c1-200)
if [ "$code" -eq 124 ] || [ "$code" -ge 126 ] || echo "$out" | grep -qE "^(ERROR: .*(Analysis|Loading|repository|server|fetch)|FATAL|slice-lock:)"; then
  verdict="INCONCLUSIVE (exit $code)"
elif echo "$out" | grep -q 'passes its trial'; then
  verdict="NOT-CAUGHT"
elif echo "$out" | grep -qE "has goals that|this hole|the two types|the two sides|but this has type|grind|rw\`|no longer|does not follow|needs \`|answer each goal"; then
  verdict="caught-by-proof"
elif echo "$out" | grep -qE "^error: (a value that can't be dropped|mismatched types|expected|cannot|unresolved|private)"; then
  verdict="caught-by-checker"
else
  verdict="INCONCLUSIVE (exit $code)"
fi
records="${PLANT_RECORDS:-docs/plants}"
mkdir -p "$records"
slug=$(echo "$name" | tr -c 'A-Za-z0-9' '-' | tr -s '-' | cut -c1-90 | sed 's/-$//')
{
  echo "plant: $name"
  echo "target: $target.dev (tools/b run), exit $code"
  echo "verdict: $verdict"
  echo "commit: $(git rev-parse --short HEAD)"
  echo
  echo "## Exact diff (reverted after the run)"
  echo "$diff"
  echo
  echo "## Refusal diagnostic"
  echo "$out" | grep -vE '^(INFO:|Loading|Analyzing|Computing|\[[0-9,]+ / |WARNING: Build options|Target |  bazel-bin)' | head -600
} > "$records/$slug.txt"
echo "$verdict | $name | $file | $first"
