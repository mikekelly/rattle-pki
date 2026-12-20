#!/usr/bin/env bash
# tools/plant.sh FILE TARGET 'PYTHON-OLD' 'PYTHON-NEW' NAME: plant one bug as an exact text
# replacement, run the target's trial (.dev), report whether the build refused it, and restore
# the file from git. Run only when no other build reads this checkout.
set -uo pipefail
cd "$(dirname "$0")/.."
file="$1"; target="$2"; old="$3"; new="$4"; name="$5"
git diff --quiet -- "$file" || { echo "plant: $file has local changes" >&2; exit 2; }
python3 -I -c 'import sys; p,o,n=sys.argv[1:4]; s=open(p).read(); assert s.count(o)==1, "old text must occur once"; open(p,"w").write(s.replace(o,n))' "$file" "$old" "$new" || exit 2
out=$(timeout 1200 tools/b run "$target.dev" 2>&1)
git checkout -- "$file"
if echo "$out" | grep -q 'passes its trial'; then
  echo "NOT CAUGHT | $name | $file"
else
  first=$(echo "$out" | grep -E '^error' | head -1 | cut -c1-160)
  echo "caught | $name | $file | $first"
fi
