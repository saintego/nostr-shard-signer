# D0: One derived root

- **Status:** Accepted (#73 draft 9; what is built is tracked in #96 and its issues)
- **Source:** #73, [v1 spec draft 9](https://github.com/saintego/nostr-shard-signer/issues/73#issuecomment-7040041467), section "Why one root, and what keeps it". Not numbered there; D0 here.

## Decision

**Why not several roots.** Each login deriving its own root gives several accounts, the confusion D25 fixes. Each login keeping its own copies of the identities' keys needs every login present whenever an identity is added, so the copies go stale; copying the **root** once per link avoids that, and that copy is the envelope. **Why derived, not random:** the primary login recovers everything with nothing stored, so no wiped store can lose it; a random root kept in N stores is gone once all N are wiped. Envelopes were the base design in draft 1, moved to v2 in later drafts (#71), and come back in v1 for linked sign-ins only (D25). A 2-of-3 split as D2 itself was considered and rejected: on shared-sign-in sites the site login is the global login, so a new device would hold only one share; it is used where it works, for protected site accounts (D26).

**Durability as a rule:**

| What | Survives while any one of these exists |
|---|---|
| Derived identities | the primary provider account; the written master key; for a linked sign-in, a copy of its envelope (Evolu or a relay pointer) |
| Stored identities, labels, pairings, link secrets | the Evolu global list; a backup file (opened with the root) |
| Protected site accounts | two of: the site's project (site login), the global account (any way above), a device share or a backup file |
| Per-site caches | the device (convenience only; the logins rebuild them) |

**Not used:** Blossom. Everything there is public, so it could hold only ciphertext that anyone can collect and keep until a key leaks, the same weakness as relays with nothing gained. The backup file goes to the user's own computer or cloud.
