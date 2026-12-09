# Architecture decision records

One file per decision that is costly to reverse: what was decided, why, and what follows from it. Issues stay the list of work and link the decision (`D22`) instead of repeating it.

- **Ids:** the decisions keep the numbers they have in #73's v1 spec (D1 to D26), since code, comments and issues already cite them. New decisions take the next free number (D27, …); D0 is draft 9's "Why one root", which had no number.
- **Source:** the text of D1 to D26 is draft 9 of the v1 spec (#73), with the update after check C16 and the changes proposed in draft 10, each marked. Claims, scenarios, checks and open questions stay in #73 and #75.
- **Status:** `Proposed` (written down, not agreed), `Accepted`, `Deferred` (moved to a later version), `Superseded by Dn`, `Rejected`. Accepted means agreed, not necessarily built; what is built is tracked in #96 and its issues.
- **Changing a decision:** write the change into the decision's file with its date and source, or a new decision that supersedes it. Until the user agrees, a change is `Proposed`.
- **Draft 10** (#73) lists what building v1 (#96) and its review (#135–#145) changed. It waits for approval as the spec; its changes are copied into the files as Proposed. Once approved, their status becomes Accepted.

| Id | Decision | Status |
|---|---|---|
| [D0](D00-one-derived-root.md) | One derived root (draft 9, "Why one root") | Accepted |
| [D1](D01-identities.md) | Identities | Accepted |
| [D2](D02-derivation-frozen.md) | Derivation, frozen | Accepted |
| [D3](D03-sites-with-their-own-clientid.md) | Sites with their own `clientId` | Accepted |
| [D4](D04-shared-sign-in-sites.md) | Shared-sign-in sites (#56) | Accepted; draft 10 changes Proposed |
| [D5](D05-sign-up-sign-in.md) | Sign up / Sign in | Accepted; draft 10 changes Proposed |
| [D6](D06-per-site-caches.md) | Per-site caches | Accepted; draft 10 changes Proposed |
| [D7](D07-markers.md) | Markers | Accepted |
| [D8](D08-welcome-back-pairing-unpairing-bringing-an.md) | Welcome back, pairing, unpairing, bringing an account over | Accepted; draft 10 changes Proposed |
| [D9](D09-stored-identities.md) | Stored identities | Accepted; draft 10 changes Proposed |
| [D10](D10-backup-and-restore.md) | Backup and restore | Accepted |
| [D11](D11-evolu.md) | Evolu | Accepted; draft 10 changes Proposed |
| [D12](D12-finding-identities-again-new-indexes.md) | Finding identities again; new indexes | Accepted; draft 10 changes Proposed |
| [D13](D13-trust-rule.md) | Trust rule (fix for #61) | Accepted; draft 10 changes Proposed |
| [D14](D14-several-identities-per-site.md) | Several identities per site | Accepted |
| [D15](D15-profiles.md) | Profiles | Accepted |
| [D16](D16-stable-signerkey.md) | Stable `signerKey` | Accepted |
| [D17](D17-sovereign-tier.md) | Sovereign tier (#72) | Accepted |
| [D18](D18-availability.md) | Availability | Accepted |
| [D19](D19-native-apps.md) | Native apps | Accepted |
| [D20](D20-amber-and-extension-users.md) | Amber and extension users | Accepted; draft 10 changes Proposed |
| [D21](D21-operator-safeguards.md) | Operator safeguards | Accepted; draft 10 changes Proposed |
| [D22](D22-sensitive-ui.md) | Sensitive UI | Accepted; draft 10 changes Proposed |
| [D23](D23-where-things-live.md) | Where things live | Accepted; draft 10 changes Proposed |
| [D24](D24-the-signer-in-its-own-tab.md) | The signer in its own tab (opt-in) | Accepted |
| [D25](D25-several-providers-on-one-account.md) | Several providers on one account (update 3, review 8; #98) | Accepted; draft 10 changes Proposed |
| [D26](D26-protected-site-accounts.md) | Protected site accounts (sites with their own `clientId`) | Deferred (#99) |
