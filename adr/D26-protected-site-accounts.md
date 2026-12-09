# D26: Protected site accounts (sites with their own `clientId`)

- **Status:** Deferred: moved out of v1 to #99 (2026-11-20, after C16)
- **Source:** #73, [v1 spec draft 9](https://github.com/saintego/nostr-shard-signer/issues/73#issuecomment-7040041467), [decisions after C16](https://github.com/saintego/nostr-shard-signer/issues/73#issuecomment-7044452221)

## Decision

A third kind at Sign up, next to "only for this site" and "my global account": **"A protected account for this site"**, which **neither the site's owner nor the shared sign-in's operator can open alone**. Its key *S* is a 2-of-3 split over the secp256k1 group order *n*: share 1 = `HKDF(site login key, "…/v1/protected/site/" + origin)`, share 2 = `HKDF(root, "…/v1/protected/global/" + origin)`, both reduced mod *n* (D2's "/retry" for 0). They fix the line *f(x) = S + a·x* with *f(1)*, *f(2)*: *S = 2·f(1) − f(2)*, and the **device share** *D = f(3) = 2·f(2) − f(1)* is computed once and kept **only in that browser**, sealed with the device secret (D6). **Opening:** site login + *D* (everyday; only the site's Web3Auth quota); site login + global sign-in (a new device, which then writes *D*); global sign-in + *D* (the site's project gone, on a device that has *D*). **The backup file carries *D*** for each protected account (encrypted to the root), so the backup plus the global sign-in also opens it, and `/restore` can export it; the operator has neither the file nor *D*. Share 2 comes from the root, so linked full sign-ins work too. **It works only on its own site**; "Use on other sites" turns it into a stored identity (D9), which the global account can open alone (warned). **Losing the site's project and every copy of *D* and the backup loses it** (stated). Not for shared-sign-in sites (there the site login is the global login). The signer's code still sees *S* while signing, as it sees every key.

## Update after C16

D26 moved out of v1 to #99, with scenarios 64–67 and the comparison with global accounts. Draft 9's D1, D5, the kinds table, the durability row and the claims about protected accounts apply only once #99 is built.
