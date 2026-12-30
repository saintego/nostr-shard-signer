#!/usr/bin/env bash
# Copy only the signer into <out-dir>: what the signer's origin serves, and
# nothing else (#60: every script on the signer's origin can read its storage).
# Used by the deploy workflow (the hosted signer, https://signer.shardsigner.com),
# the PR preview and vercel.json. Run `npm run build --workspace=bunker` first.
#
# Usage: scripts/assemble-signer.sh <out-dir>
#   <out-dir>/signer.html        → the signer (from bunker/dist/index.html)
#   <out-dir>/restore/index.html → the /restore page (#87)
#   <out-dir>/assets/            → Vite-hashed JS/CSS chunks
#   <out-dir>/nostr-bridge.js    → the bridge, served next to its signer
#   <out-dir>/v/<version>/nostr-bridge.js → released versions, for apps that pin one (#18)
#   <out-dir>/_headers           → response headers on Cloudflare Pages (ignored elsewhere)
# <out-dir> is where the build's base path (SIGNER_BASE, /nostr-shard-signer/
# by default) is served: bunkerOrigin is https://<host><base path>.
set -euo pipefail
cd "$(dirname "$0")/.."

out=${1:?usage: scripts/assemble-signer.sh <out-dir>}
rm -rf "$out"
mkdir -p "$out/restore"
cp bunker/dist/index.html "$out/signer.html"
cp bunker/dist/restore.html "$out/restore/index.html"
cp -r bunker/dist/assets "$out/assets"
cp nostr-bridge.js "$out/nostr-bridge.js"
node scripts/freezeBridge.mjs --check
for version in $(node -p "Object.entries(require('./bridgeVersions/versions.json')).filter(([, v]) => v.hosted).map(([k]) => k).join(' ')"); do
  mkdir -p "$out/v/$version"
  cp "bridgeVersions/$version/nostr-bridge.js" "$out/v/$version/nostr-bridge.js"
done
# No frame-ancestors or X-Frame-Options: the signer must be embeddable. No
# Cross-Origin-Opener-Policy: the sign-in window answers its opener, the
# signer's frame on the site, whose page sets no such policy. The CSP is a
# <meta> tag in each page, so it holds on any host. /v/: a released bridge never
# changes, and a page that checks its hash (integrity) needs CORS.
cat > "$out/_headers" <<'HEADERS'
/*
  X-Content-Type-Options: nosniff
  Strict-Transport-Security: max-age=31536000; includeSubDomains
  X-Robots-Tag: noindex
/v/*
  Access-Control-Allow-Origin: *
  Cache-Control: public, max-age=31536000, immutable
HEADERS
