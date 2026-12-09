# D17: Sovereign tier (#72)

- **Status:** Accepted (#73 draft 9; what is built is tracked in #96 and its issues)
- **Source:** #73, [v1 spec draft 9](https://github.com/saintego/nostr-shard-signer/issues/73#issuecomment-7040041467)

## Decision

"Use my own signer"; personal mode (own `clientId`, no per-site domain check, root from the owner's login); sign-in and prompts in a popup by default. Owner settings: the deploy config, plus **remote settings as regular, append-only events, one per change**, signed by a config key (never exposed through `window.nostr`), that can only tighten; **the signer queries all relays and applies the union** of the events **newer than the deploy config's "remote settings since `<date>`"**. Only the config key signs these events, so a relay can't move that date. To undo a remote block, the owner moves the date in a deploy; the owner is reminded to copy remote blocks into the deploy config (relays may drop old events, C13). Blocked sites and the passkey owner gate in v1; alerts (best-effort) and the PIN gate in v1.1. **Passkey rules** (C5, C20; also D20 and Evolustr): **create** in the iframe where the browser allows it, in the signer's popup on Safari; **unlock** in the iframe (works everywhere tested); **one WebAuthn call per click**; **`NotAllowedError` on unlock means "Try again"**, never a dead end; **several passkeys** for the signer's address are expected (the iframe can't remember which one it made), so **each passkey has its own wrap**.
