#!/usr/bin/env bash
# tools/plant.sh FILE TARGET OLD NEW NAME: plant one bug as an exact text replacement (OLD must
# occur exactly once), run the target's trial (`tools/b run TARGET.dev`), restore the file from
# git, and report one line: NAME, the file, and how the build answered:
#   caught-by-proof   the trial printed a Rattle/AnTT refusal (an open goal, a hand proof that
#                     no longer checks, a type mismatch in a proof);
#   caught-by-checker the compiler refused the code itself (linearity, types, privacy);
#   NOT-CAUGHT        the trial passed;
#   INCONCLUSIVE      a timeout (exit 124), a signal, a Bazel analysis/loading/server or slice
#                     lock failure (checked first), or anything else: never counted as a catch.
# The first refusal line is printed after the verdict. Run only when no other build reads this
# checkout (CONVENTIONS.md, "Planting bugs").
set -uo pipefail
cd "$(dirname "$0")/.."
file="$1"; target="$2"; old="$3"; new="$4"; name="$5"
git diff --quiet -- "$file" || { echo "plant: $file has local changes" >&2; exit 2; }
python3 -I -c 'import sys; p,o,n=sys.argv[1:4]; s=open(p).read(); assert s.count(o)==1, "old text must occur once"; open(p,"w").write(s.replace(o,n))' "$file" "$old" "$new" || exit 2
out=$(timeout 1200 tools/b run "$target.dev" 2>&1); code=$?
git checkout -- "$file"
first=$(echo "$out" | grep -E '^error' | head -1 | cut -c1-200)
if [ "$code" -eq 124 ] || [ "$code" -ge 126 ] || echo "$out" | grep -qE "^(ERROR: .*(Analysis|Loading|repository|server|fetch)|FATAL|slice-lock:)"; then
  verdict="INCONCLUSIVE (exit $code)"
elif echo "$out" | grep -q 'passes its trial'; then
  verdict="NOT-CAUGHT"
elif echo "$out" | grep -qE "has goals that|this hole|the two types|the two sides|grind|rw\`|no longer|does not follow|needs \`|answer each goal|no \`.*-goal\`"; then
  verdict="caught-by-proof"
elif echo "$out" | grep -qE "^error: (a value that can't be dropped|mismatched types|expected|cannot|unresolved|private)"; then
  verdict="caught-by-checker"
else
  verdict="INCONCLUSIVE (exit $code)"
fi
echo "$verdict | $name | $file | $first"
