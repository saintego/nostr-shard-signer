# Released versions of nostr-bridge.js

One copy per release, made with `npm run freeze:bridge` when the npm package's version is bumped. **A copy never changes**: apps pin it by its hash (`versions.json`), and CI refuses a PR that edits or removes one.

- `hosted: true`: served at `https://signer.shardsigner.com/v/<version>/nostr-bridge.js`.
- `hosted: false` (0.1.1): only for the tests. That bridge looks for the signer at its old address, so nobody should start using it.

`tests/oldBridges.spec.ts` runs every version against the current signer (#20).
