#!/usr/bin/env bash
# Copy only the signer into <out-dir>: what a self-hosted signer's origin
# should serve, and nothing else (#60: every script on the signer's origin can
# read its storage). Used by vercel.json. Run `npm run build --workspace=bunker` first.
#
# Usage: scripts/assemble-signer.sh <out-dir>
#   <out-dir>/signer.html        → the signer (from bunker/dist/index.html)
#   <out-dir>/restore/index.html → the /restore page (#87)
#   <out-dir>/assets/            → Vite-hashed JS/CSS chunks
#   <out-dir>/nostr-bridge.js    → the bridge, served next to its signer
# The build's base path is /nostr-shard-signer/, so <out-dir> is that folder
# of the site: bunkerOrigin is https://<host>/nostr-shard-signer.
set -euo pipefail
cd "$(dirname "$0")/.."

out=${1:?usage: scripts/assemble-signer.sh <out-dir>}
rm -rf "$out"
mkdir -p "$out/restore"
cp bunker/dist/index.html "$out/signer.html"
cp bunker/dist/restore.html "$out/restore/index.html"
cp -r bunker/dist/assets "$out/assets"
cp nostr-bridge.js "$out/nostr-bridge.js"
