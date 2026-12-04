#!/usr/bin/env bash
# Copy the portal, docs and examples into the GitHub Pages layout: the hosted
# site at https://saintego.github.io/nostr-shard-signer/. The signer itself is
# not part of it: it has an origin of its own (#60, scripts/assemble-signer.sh).
# The PR preview and scripts/local.sh put both in one folder.
#
# Usage: scripts/assemble-site.sh <out-dir>
#   <out-dir>/nostr-bridge.js    → a copy of the bridge (the portal loads it)
#   <out-dir>/site-config.js     → portal client ID, signer origin, registrar URL
#   <out-dir>/portal/index.html, <out-dir>/index.html → developer portal
#   <out-dir>/portal/*.css, *.js → its styles and modules, for both
#   <out-dir>/llms*.txt, <out-dir>/examples/ → docs for AI coding agents
set -euo pipefail
cd "$(dirname "$0")/.."

out=${1:?usage: scripts/assemble-site.sh <out-dir>}
mkdir -p "$out/portal"
cp nostr-bridge.js "$out/nostr-bridge.js"
cp site-config.js "$out/site-config.js"
cp portal/index.html portal/*.css portal/*.js "$out/portal/"
cp portal/index.html "$out/index.html"
cp llms.txt llms-full.txt "$out/"
cp -r examples "$out/examples"
