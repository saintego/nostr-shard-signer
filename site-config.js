/**
 * site-config.js: settings of the hosted site (portal, examples), in one place.
 * Deployed next to nostr-bridge.js by scripts/assemble-site.sh. Apps don't use
 * it: they pass their own clientId to NostrBridge.init().
 */
window.NOSTR_SHARD_SITE = Object.freeze({
  // The portal's Web3Auth client ID, registered for https://saintego.github.io
  // (the portal's page), https://signer.shardsigner.com (the signer, #60)
  // and the PR preview origin, via the portal's Register tab.
  portalClientId:
    "BAOAjkerFp9u0leoDRvFeYVVt4h8v_xtHR863RaY2jg_epR3QDKmXR3sU18BW4mQTQvTDQh4FOPyNGj6wJLeH4Y",
  // Where the portal and examples find the signer (#60). On the hosted site
  // (GitHub Pages) it's the signer's own origin; anywhere else (the PR preview,
  // scripts/local.sh, the tests) the signer is served next to these pages.
  signerOrigin:
    location.hostname === "saintego.github.io"
      ? "https://signer.shardsigner.com"
      : `${location.origin}/nostr-shard-signer`,
  // The deployed registrar Worker.
  registrarUrl: "https://nostr-shard-registrar.nostr-shard-signer.workers.dev",
});
