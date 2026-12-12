# @nostr-post/ui, vendored

`ui.css` and `tokens.css` are nostr-post's released stylesheets, byte for byte: the version in
`VERSION`, downloaded by `scripts/vendor-nostr-post-ui.sh` and checked against the SHA-256 sums in
`scripts/nostr-post-ui.sha256` (#174). `tests/vendorUi.spec.ts` checks them again on every test run,
so don't edit them here: a missing variant goes to `@nostr-post/ui` first, then a new release is
vendored.

The primitives (`np-button np-filled`, `np-input`, `np-card`, `np-message np-error`, …) and the
`--np-*` tokens are documented in the kit's
[packages/ui/README.md at v0-final](https://github.com/stufftr-org/kit/blob/v0-final/packages/ui/README.md),
its last state as nostr-post (the kit is now stufftr, with `str-` names: #308).
