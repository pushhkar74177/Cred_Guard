#!/usr/bin/env bash
# Regenerate the Word copies of the documents:
#   ../Documents/0*.md  ->  ../Documents/Word/<same name>.docx
# The Markdown files are the originals; run this after editing one.
set -eu
HERE="$(cd "$(dirname "$(readlink -f "$0")")/.." && pwd)"
DOCS="$(dirname "$HERE")/Documents"
command -v pandoc >/dev/null || { echo "pandoc is missing: sudo pacman -S pandoc"; exit 1; }
mkdir -p "$DOCS/Word"
cd "$DOCS"                      # so relative links and images resolve
for md in 0*.md; do
  out="Word/${md%.md}.docx"
  pandoc -f gfm --toc=false -o "$out" "$md"
  echo "  $md -> Documents/$out"
done
