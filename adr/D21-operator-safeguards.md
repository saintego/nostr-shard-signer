# D21: Operator safeguards

- **Status:** Accepted (#73 draft 9; what is built is tracked in #96 and its issues); changes from draft 10 are Proposed (waiting for approval as the spec)
- **Source:** #73, [v1 spec draft 9](https://github.com/saintego/nostr-shard-signer/issues/73#issuecomment-7040041467), [draft 10](https://github.com/saintego/nostr-shard-signer/issues/73#issuecomment-7205264262)

## Decision

Before the shared `clientId` is enabled: #49 done (dedicated account, hardware-key 2FA). **Web3Auth checks the allowlist at Login, not at `init()`** (C2, C16): an origin off the list can't obtain a key. **Canary:** the signer checks that the shared project's allowlist is a subset of the expected set (main and second origin) and refuses shared sign-in if it lists an unknown origin: a **kill switch**, not a prevention. **If the allowlist can't be read, shared sign-in stays on** (fail open) and the outside monitor alerts. **Key export must stay on** in the shared project: with it off, Login works but no key can be obtained (C17); the monitor watches that setting too. Damage after a takeover is limited by the **outside monitor**: removing an origin applies within seconds (C2), so the exposure window is the alert time. The UI says the operator can open global identities. **The monitor also signs in with a test account now and then and compares its npub with the expected one**, since no CI vector sees a dashboard change to the connections (D25). No PIN or other in-signer secret against the operator. **Sites whose own `clientId` has key export off** get a clear message ("this site's sign-in setup doesn't allow Nostr keys") instead of a failure (built: `KEY_EXPORT_OFF`, with a fix hint in the page's console; extension and bunker sign-in keep working). C15 also asks whether the key-export setting can be read from outside.

## Changes in draft 10 (waiting for approval as the spec)

What building v1 (#96) and its review (#135–#145) changed:

**D21 (safeguards):**
- **The canary** re-reads the shared project's configuration when its reading is older than 5 minutes.
- **The monitor** (every 6 hours, `scripts/sharedProjectExpected.json`) also compares the **sign-in connections**. A listed connection changing or disappearing fails, and so does a new one joining a listed group, since that could sign in as those users. A new method in a group of its own gives only new accounts: reported, not failed.
- **The test-account sign-in** moves to later (#148).
