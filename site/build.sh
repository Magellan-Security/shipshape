#!/bin/sh
# Assembles the GitHub Pages site: the landing page, and the demo report for the
# fictional organization in src/demo.rs with its findings.json and findings.csv.
# Usage: site/build.sh <shipshape binary> <output directory, which must not exist>
set -eu

bin=$1
out=$2
here=$(dirname "$0")

if [ -e "$out" ]; then
  echo "site/build.sh: $out already exists" >&2
  exit 1
fi
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
render="$tmp/demo" # `shipshape demo --out` makes this directory itself.
"$bin" demo --no-open --no-pdf --quiet --out "$render"

mkdir -p "$out/demo"
cp "$here/index.html" "$here/site.css" "$here/preview.png" "$out/"
# The published demo gets a title and link-preview tags (site/demo-head.html) in place
# of the report's own <title> line, so a shared link shows a card. Reports that
# Shipshape writes for an organization are left as they are.
awk -v head="$here/demo-head.html" '
  !done && /^<title>/ {
    while ((r = (getline line < head)) > 0) print line
    if (r < 0) { print "site/build.sh: cannot read " head > "/dev/stderr"; done = 1; exit 1 }
    done = 1; next
  }
  { print }
  END { if (!done) { print "site/build.sh: no <title> line in the demo report" > "/dev/stderr"; exit 1 } }
' "$render/report.html" > "$out/demo/index.html"
cp "$render/findings.json" "$render/findings.csv" "$out/demo/"
# Shipshape writes reports readable by their owner only; this one is public.
chmod -R u=rwX,go=rX "$out"
echo "site written to $out"
