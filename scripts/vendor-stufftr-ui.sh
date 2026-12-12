#!/usr/bin/env bash
# Vendor the stufftr kit's visual language (@stufftr/ui: --str-* tokens and the
# str-* primitives; the kit was nostr-post, #308) into
# bunker/src/vendor/stufftr-ui/, from a pinned release on the kit's site,
# checked against SHA-256 sums kept in this repo (#174).
#
# Usage: scripts/vendor-stufftr-ui.sh
#   Downloads the version in scripts/stufftr-ui.version from
#   https://stufftr-org.github.io/kit/ui/<version>/ and checks it against
#   scripts/stufftr-ui.sha256. STUFFTR_UI_BASE replaces the site (e.g.
#   https://raw.githubusercontent.com/stufftr-org/kit/main/packages/ui/releases)
#   where the site can't be reached: the sums still decide.
#
# To move to a newer release: put its version in scripts/stufftr-ui.version,
# its SHA256SUMS (stufftr-org/kit: packages/ui/releases/<version>/SHA256SUMS,
# or /ui/<version>/SHA256SUMS on its site) in scripts/stufftr-ui.sha256, read
# the diff of the CSS, and run this.
#
# The files are bundled into the signer, never loaded from the kit's site at
# run time: the signer shows keys and secret phrases, and a stylesheet from
# another origin could read input values through CSS selectors.
set -euo pipefail
cd "$(dirname "$0")/.."
version=$(tr -d '[:space:]' < scripts/stufftr-ui.version)
base=${STUFFTR_UI_BASE:-https://stufftr-org.github.io/kit/ui}
out=bunker/src/vendor/stufftr-ui
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

for f in ui.css tokens.css; do
  curl -fsSL "$base/$version/$f" -o "$tmp/$f"
done
# Only files that match the sums kept here reach the repo.
(cd "$tmp" && sha256sum -c --strict "$OLDPWD/scripts/stufftr-ui.sha256")

mkdir -p "$out"
cp "$tmp/ui.css" "$tmp/tokens.css" "$out/"
cat > "$out/VERSION" <<TXT
@stufftr/ui $version
from $base/$version/
checked against scripts/stufftr-ui.sha256
TXT
echo "vendored @stufftr/ui $version into $out"
