#!/usr/bin/env bash
# Copies only the public site files into dist/ for Cloudflare Pages.
# Build command: bash scripts/build-cloudflare.sh   Output directory: dist
set -euo pipefail
cd "$(dirname "$0")/.."
rm -rf dist
mkdir dist
cp -- *.html *.js *.png *.svg robots.txt sitemap.xml _headers dist/
cp -R assets css data img js dist/

# Cloudflare Pages rejects files over 25 MiB.
big=$(find dist -type f -size +25M)
if [ -n "$big" ]; then
  echo "Files over Cloudflare's 25 MiB limit:" >&2
  echo "$big" >&2
  exit 1
fi
echo "Built $(find dist -type f | wc -l) files"
