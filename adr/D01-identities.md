# D1: Identities

- **Status:** Accepted (#73 draft 9; what is built is tracked in #96 and its issues)
- **Source:** #73, [v1 spec draft 9](https://github.com/saintego/nostr-shard-signer/issues/73#issuecomment-7040041467)

## Decision

**Simple (site-only):** the site login's key is the identity. **Derived:** from the global login's key (D2); every identity on a shared-sign-in site and every global identity on other sites. **Protected (sites with their own `clientId`, D26):** split between the site login, the global account and the device, so neither the site's owner nor the operator opens it alone. **Stored:** not derived from a login (imported nsec, a site-only account brought under the global account), kept in Evolu (D9). **On the shared project the login key itself is never an identity and never exportable as one:** identity 0 is derived.
