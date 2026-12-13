# @stufftr/ui, vendored

`ui.css` and `tokens.css` are the stufftr kit's released stylesheets (the kit was nostr-post), byte
for byte: the version in `VERSION`, downloaded by `scripts/vendor-stufftr-ui.sh` and checked against
the SHA-256 sums in `scripts/stufftr-ui.sha256` (#174). `tests/vendorUi.spec.ts` checks them again
on every test run, so don't edit them here: a missing variant goes to `@stufftr/ui` first, then a
new release is vendored.

The primitives (`str-button str-filled`, `str-input`, `str-card`, `str-message str-error`, …) and
the `--str-*` tokens are documented in the kit's
[packages/ui/README.md](https://github.com/stufftr-org/kit/blob/main/packages/ui/README.md).
