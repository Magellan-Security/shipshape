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
cp "$here/index.html" "$here/site.css" "$out/"
cp "$render/report.html" "$out/demo/index.html"
cp "$render/findings.json" "$render/findings.csv" "$out/demo/"
# Shipshape writes reports readable by their owner only; this one is public.
chmod -R u=rwX,go=rX "$out"
echo "site written to $out"
