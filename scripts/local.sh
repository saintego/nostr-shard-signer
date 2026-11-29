#!/usr/bin/env bash
# Build and serve the GitHub Pages layout locally, for testing the portal and
# signer together at http://localhost:3000/nostr-shard-signer/portal/
#
# The signer is built with VITE_LOCAL_TEST=true, which skips the NIP-33 registry
# check for localhost parents (the registrar refuses localhost domains).
# Never deploy this build.
set -euo pipefail
cd "$(dirname "$0")/.."

VITE_LOCAL_TEST=true npm run build --workspace=bunker

# The PR preview's layout: the site and the signer in one folder, nested
# under /nostr-shard-signer/ (the hosted signer has its own origin, #60).
root=.local-site
site=$root/nostr-shard-signer
rm -rf "$root"
scripts/assemble-signer.sh "$site" # the signer first: it empties the folder
scripts/assemble-site.sh "$site"
# Serve portal/ as its index.html, but keep signer.html as-is: serve's clean-URL
# redirect to /signer would drop the query string the bridge passes.
echo '{ "cleanUrls": ["!**/signer.html"] }' > "$root/serve.json"

echo
echo "Portal: http://localhost:3000/nostr-shard-signer/portal/"
echo
npx serve "$root" -l 3000
