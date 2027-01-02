/**
 * nostr-bridge.js
 *
 * Injects window.nostr into any web page — supporting Web3Auth OAuth, NIP-46 bunkers (Amber,
 * nsecBunker…), and native extensions (Alby, nos2x…). The private key is held only in a sandboxed
 * cross-origin iframe and never accessible to parent page JS.
 *
 * PUBLIC API — Use standard NIP-07 calls:
 *
 *   window.nostr.getPublicKey()                     // returns hex pubkey
 *   window.nostr.signEvent(event)                   // returns signed event
 *   window.nostr.nip04?.encrypt(pubkey, plaintext) // returns ciphertext
 *   window.nostr.nip04?.decrypt(pubkey, ciphertext)// returns plaintext
 *   window.nostr.nip44?.encrypt(pubkey, plaintext) // returns ciphertext
 *   window.nostr.nip44?.decrypt(pubkey, ciphertext)// returns plaintext
 *
 * Evolustr Signer API (https://github.com/saintego/evolustr, SPEC §5): a key
 * per app for its encrypted data, derived inside the signer iframe:
 *
 *   window.nostr.evolustr.capabilities()           // what the signer offers this page
 *   window.nostr.evolustr.getWrapKey()              // 32-byte key (base64url) for this origin
 *   window.nostr.evolustr.enrollPasskey()           // add a signer passkey
 *
 *   These may wait for the user to click inside the signer: no timeout applies.
 *
 * INITIALIZATION (required):
 *
 *   <script src="https://signer.shardsigner.com/nostr-bridge.js"></script>
 *   <script>
 *     NostrBridge.init({
 *       // Everything is optional. Without clientId, Google/Apple/X sign-in goes
 *       // through the hosted signer's shared project (free while donations cover
 *       // it; may be limited or become paid), next to NIP-07 extensions and
 *       // NIP-46 bunkers.
 *       clientId:       "YOUR_WEB3AUTH_CLIENT_ID",    // your own Web3Auth project for Google/Apple/X; allowlist your origin in Web3Auth
 *       nostrOnly:      false,                        // true: extension or bunker sign-in only, no Google/Apple/X
 *       globalLogin:    "offer",                      // with clientId: "offer" | "off" | "require" the user's global account
 *       bunkerOrigin:   "https://yourdomain.com/path",// self-hosted signer; defaults to the hosted one
 *       forceIframe:    false,                        // skip native extensions if true
 *       layout:         "floating",                   // "floating" | "in-place"
 *       buttonSize:     "standard",                   // "standard" | "large_social_grid"
 *       mountSelector:  "#nostr-btn",                 // only used when layout === "in-place"
 *       poweredBy:      true,                         // false hides the library link on the sign-in sheet
 *       locale:         "es",                         // the widget's language, if the signer has it
 *       signInUi:       "panel",                      // shared sign-in: "panel" (Web3Auth's, in the widget) | "buttons" (the signer's own, in its window)
 *       permissions:    ["chats", "sync"],            // permission groups the app needs, asked together once (also NIP-46 perms)
 *       appSettings:    false,                        // true: "More" in the widget opens your page's settings, see below
 *     });
 *   </script>
 *
 * Docs for AI coding agents: https://saintego.github.io/nostr-shard-signer/llms.txt
 * TypeScript types:          https://raw.githubusercontent.com/saintego/nostr-shard-signer/main/nostr-bridge.d.ts
 * Bundled apps:              npm install nostr-shard-signer, then loadNostrBridge(config)
 *                            in place of this script tag and NostrBridge.init(config).
 *
 * Or let the script tag carry the config (init() runs automatically when the
 * tag has any of the data-* options, e.g. data-layout alone for the defaults):
 *
 *   <script src=".../nostr-bridge.js" data-client-id="YOUR_WEB3AUTH_CLIENT_ID"
 *           data-layout="floating"></script>
 *   <script src=".../nostr-bridge.js" data-nostr-only="true"></script>
 *
 * init() is idempotent: later calls return the first call's promise.
 * NostrBridge.ready resolves once it has completed.
 *
 * OPTIONAL: React to login/logout, use your own buttons:
 *
 *   const unsubscribe = NostrBridge.onAuthChange(({ loggedIn, pubkey }) => { ... });
 *   window.addEventListener("nostr-bridge:auth", (e) => e.detail); // same data
 *   NostrBridge.login();  // opens the sign-in modal
 *   NostrBridge.logout();
 *   NostrBridge.openPanel(); // opens the widget's panel, as a click on the avatar does
 *
 *   The legacy form still fires: a "message" event with
 *   e.data.type === "AUTH_STATE" and e.origin === "".
 *
 * OPTIONAL: Open your app's settings from the widget (appSettings: true). The
 * widget closes and the page shows its own panel; e.detail is the DOMRect
 * the widget had, to put the panel in the same place:
 *
 *   window.addEventListener("nostr-bridge:app-settings", (e) => openSettings(e.detail));
 *
 * OPTIONAL: React to setup errors (also logged to the console with a fix hint):
 *
 *   window.addEventListener("message", (e) => {
 *     if (e.data?.type === "SIGNER_ERROR" && e.origin === "") {
 *       console.log(e.data.code, e.data.message, e.data.hint);
 *     }
 *   });
 *
 * OPTIONAL BRIDGE METHODS (internal use, not typically needed):
 *   - NostrBridge.getSavedSession()   // Get cached session from localStorage
 *   - NostrBridge.getAuthState()      // Get current auth state
 *
 * Security notes:
 *  - The private key is held ONLY in a cross-origin iframe; Same-Origin Policy makes
 *    it unreachable from parent page JS, regardless of XSS attacks.
 *  - bunkerOrigin is validated on every postMessage.
 *  - event.source is checked against the specific iframe; "null" origins rejected.
 *  - Native extension probes have a 5-second timeout to prevent hanging.
 *  - Disconnect detection (Alby/WNJ): probed on tab focus regain via visibilitychange.
 */

((global) => {
  'use strict';

  // Only available while the script's top level runs; read by autoInit().
  const currentScript = document.currentScript;

  // ── Constants ─────────────────────────────────────────────────────────────────
  const EXTENSION_QUIET_MS = 15000; // No answer for this long: the widget says so (#327)
  const EXTENSION_TIMEOUT_MS = 5000; // How long to wait for a native extension
  const RPC_TIMEOUT_MS = 30000; // How long to wait for an iframe RPC reply
  const IFRAME_AUTH_STATE_TIMEOUT_MS = 10000; // How long to wait for AUTH_STATE from iframe
  const IFRAME_ID = 'nostr-signer-iframe';
  const CONTAINER_ID = 'nostr-signer-container';
  const WNJ_STYLE_ID = 'nostr-bridge-wnj-fix'; // style injected into WNJ's shadow root
  const MODE_IFRAME = 'iframe'; // signing routed to the iframe bunker
  const MODE_WNJ = 'wnj'; // signing routed to window.nostr.js signer
  // Version of the postMessage protocol between this script and signer.html.
  // Sent in the iframe URL; signer.html answers with SIGNER_HELLO, or with
  // SIGNER_ERROR PROTOCOL_UNSUPPORTED if it can't speak it. Bump it on breaking
  // changes to the messages either side sends.
  const PROTOCOL_VERSION = 1;
  // Version of the NostrBridge API that nostr-bridge.d.ts describes, checked by
  // the npm package's loader. Bump it on breaking changes to that API.
  const API_VERSION = 1;

  // Hosted deployment, used when init() is called without bunkerOrigin.
  const DEFAULT_BUNKER_ORIGIN = 'https://signer.shardsigner.com';
  const PORTAL_URL = 'https://saintego.github.io/nostr-shard-signer/portal/';
  const DOCS_URL = 'https://saintego.github.io/nostr-shard-signer/llms.txt';

  // Fix hints for SIGNER_ERROR codes sent by signer.html. They are logged in the
  // host page's console, which is where developers (and coding agents) look.
  const WEB3AUTH_ALLOWLIST =
    'the Web3Auth dashboard under Project Settings → Domains → Allowlist URLs';
  const SIGNER_ERROR_HINTS = {
    CLIENT_ID_NOT_FOUND:
      'Copy the Client ID of your Sapphire Mainnet project from the Web3Auth dashboard, ' +
      "or leave clientId out to use the hosted signer's shared sign-in.",
    DOMAIN_NOT_REGISTERED:
      "Register this page's origin for your clientId in the portal (" +
      PORTAL_URL +
      '), using ' +
      'the Update Domains tab if the clientId is already registered, or add it to ' +
      WEB3AUTH_ALLOWLIST +
      '. Either one authorizes it. The registry lookup is cached per tab, ' +
      'so reload in a new tab afterwards.',
    KEY_EXPORT_OFF:
      "Your Web3Auth project has key export turned off, so it can't give users Nostr keys. Turn " +
      "it on in the project's settings in the Web3Auth dashboard, or leave " +
      "clientId out to use the hosted signer's shared sign-in. Extensions and bunkers still work.",
    SHARED_SIGN_IN_PAUSED:
      "The hosted signer's shared Web3Auth project changed unexpectedly (a site was added to its " +
      'allowlist, or key export was turned off), so the signer paused new shared sign-ins to keep ' +
      "users' keys safe. Users already signed in, extensions and bunkers keep working. Nothing to " +
      'fix on this page; pass your own clientId to avoid depending on the shared project.',
    NESTED_FRAME:
      "The page using the signer must be the top-level window. Inside another site's frame it " +
      "can't sign in, so that site can't hide or cover the signer's prompts. Open the app in its own tab.",
    NO_SIGN_IN_METHOD:
      'This signer offers no Google/Apple/X sign-in to this page (nostrOnly, or no shared ' +
      'sign-in on this signer), and no NIP-07 extension or NIP-46 bunker is available ' +
      '(window.nostr.js failed to load, or forceIframe skipped it). Pass a clientId to offer ' +
      'Google/Apple/X sign-in.',
    WEB3AUTH_INIT_FAILED:
      'Check that clientId is your Web3Auth client ID and that the signer origin (' +
      'https://signer.shardsigner.com for the hosted signer) is in ' +
      WEB3AUTH_ALLOWLIST +
      '.',
    MISSING_ROOT_PUBKEY:
      'The signer was built without a registry key (VITE_ROOT_PUBKEY_HEX), so only the Web3Auth ' +
      'allowlist can authorize this origin. Omit bunkerOrigin to use the hosted signer, or rebuild ' +
      "your self-hosted signer with its registrar's key.",
    NOT_EMBEDDED:
      'signer.html only works inside the iframe that nostr-bridge.js creates; do not open or embed it directly. ' +
      'In Firefox, also update a copied or pinned nostr-bridge.js: the signer checks the page that embeds it.',
    PROTOCOL_UNSUPPORTED:
      'This nostr-bridge.js and the signer at bunkerOrigin are different versions. Load ' +
      "nostr-bridge.js from the signer's own origin (<bunkerOrigin>/nostr-bridge.js), or use " +
      'the nostr-shard-signer npm package, which does that for you.',
  };
  // Hints for SIGNER_WARNING codes: setup problems that don't stop sign-in.
  const SIGNER_WARNING_HINTS = {
    NOT_IN_REGISTRY:
      'Sign-in works because the origin is in the Web3Auth allowlist. Registering it in the ' +
      'portal (' +
      PORTAL_URL +
      ") keeps it working when the allowlist can't be read.",
    NOT_ALLOWLISTED:
      'Sign-in works because the origin is in the NIP-33 registry. Also add it to ' +
      WEB3AUTH_ALLOWLIST +
      '.',
    SHARED_BLOCKED:
      "The hosted signer's operator turned shared sign-in off for this site. Extension and " +
      'bunker sign-in still work. For Google/Apple/X, pass your own Web3Auth clientId.',
  };

  // ── State ────────────────────────────────────────────────────────────────────
  let config = {};
  let iframeEl = null;
  let containerEl = null;
  let iframeReady = false; // true once iframe fires "load"
  let authStateTimer = null; // cleared when AUTH_STATE arrives
  let authState = 'unknown'; // "unknown" | "loggedIn" | "loggedOut"
  let currentPubkey = null;
  const pendingQueue = []; // items waiting for AUTH_STATE to arrive
  const authKnownWaiters = []; // getPublicKey calls waiting for the first auth state (#236)
  const pendingRequests = {}; // id -> { resolve, reject, timer }
  let reqCounter = 0;
  let resolvedOrigin = null; // pinned after first valid message from iframe
  let initialized = false;
  let wnjNostr = null; // window.nostr.js implementation, captured after CDN load
  let wnjConnectedPubkey = null; // pubkey of connected extension/bunker (#307)
  let activeMode = MODE_IFRAME; // MODE_IFRAME | MODE_WNJ
  let sessionRestoreProtect = false; // true for one AUTH_STATE cycle after session restore
  let signerError = null; // set when signer.html reports a setup error before AUTH_STATE
  let signerHello = false; // the signer answered SIGNER_HELLO
  let ownSignerSignedIn = false; // the user's own signer reported a sign-in on this page (#72)
  let nativeNostrRef = null; // NIP-07 extension found on the page at init, if any
  const extensionCalls = new Set(); // calls the extension hasn't answered yet (#327)
  let extensionTimer = null;
  let extensionQuiet = false; // the widget says that the extension isn't answering
  let nativeWatchInstalled = false; // visibilitychange disconnect probe added
  let initPromise = null; // first init() call's promise; later calls return it
  let resolveReady; // resolves NostrBridge.ready once init() completes
  const readyPromise = new Promise((resolve) => {
    resolveReady = resolve;
  });
  let resolveIframeLoaded; // resolves once the signer iframe fires "load"
  const iframeLoaded = new Promise((resolve) => {
    resolveIframeLoaded = resolve;
  });
  // The iframe's app has reported its own state (AUTH_STATE / AUTH_SUCCESS): it
  // is listening and done restoring. Before that a message to it is lost (#121).
  let resolveIframeAnswered;
  const iframeAnswered = new Promise((resolve) => {
    resolveIframeAnswered = resolve;
  });
  let signerSession = null; // pubkey the signer iframe reports signed in (any mode)
  let signerSessionWaiters = []; // Evolustr calls waiting for signerSession
  const SIGNER_SESSION_TIMEOUT_MS = 15000;
  const authListeners = new Set(); // NostrBridge.onAuthChange callbacks
  let lastAuth = null; // last state given to listeners; null until known

  // ── Session cache ─────────────────────────────────────────────────────────────
  // Persists the last successful login across page reloads so the UI immediately
  // shows the correct auth state instead of flashing the sign-in button.
  const SESSION_KEY = 'nostr-bridge:session';
  const WNJ_ACCOUNT_KEY = 'nostr-bridge:wnj';
  function saveSession(pubkey, mode) {
    try {
      localStorage.setItem(SESSION_KEY, JSON.stringify({ pubkey: pubkey, mode: mode }));
    } catch (_) {}
  }
  function clearSession() {
    try {
      localStorage.removeItem(SESSION_KEY);
    } catch (_) {}
  }
  // "Sign in another way" when the extension doesn't answer (#327): this site
  // leaves the extension out, so window.nostr.js can load (it steps aside for
  // one). It lasts as long as the session made that way; without one, for long
  // enough to sign in.
  const SKIP_EXTENSION_KEY = 'nostr_bridge_skip_extension';
  const SKIP_EXTENSION_MS = 10 * 60 * 1000;
  function skipsExtension(savedSession) {
    try {
      const since = Number(localStorage.getItem(SKIP_EXTENSION_KEY));
      if (!since) return false;
      if (savedSession || Date.now() - since < SKIP_EXTENSION_MS) return true;
      localStorage.removeItem(SKIP_EXTENSION_KEY);
    } catch (_) {}
    return false;
  }
  function saveWnjPubkey(pubkey) {
    try {
      if (pubkey && /^[0-9a-f]{64}$/.test(pubkey)) localStorage.setItem(WNJ_ACCOUNT_KEY, pubkey);
      else localStorage.removeItem(WNJ_ACCOUNT_KEY);
    } catch (_) {}
  }
  function loadWnjPubkey() {
    try {
      const pk = localStorage.getItem(WNJ_ACCOUNT_KEY);
      return pk && /^[0-9a-f]{64}$/.test(pk) ? pk : null;
    } catch (_) {
      return null;
    }
  }
  // The provider a user last signed in with through the signer (#149), sent by
  // the signer only in Safari and iPhone/iPad browsers, which forget the
  // widget's sign-in when they quit: the widget then offers "Continue with
  // Google" as one tap. Kept apart from the session, which the widget's
  // signed-out state clears; only an explicit log out clears it.
  const PROVIDER_KEY = 'nostr-bridge:provider';
  const KNOWN_PROVIDERS = ['google', 'apple', 'facebook', 'twitter'];
  function rememberProvider(provider) {
    try {
      if (KNOWN_PROVIDERS.indexOf(provider) !== -1) localStorage.setItem(PROVIDER_KEY, provider);
      else localStorage.removeItem(PROVIDER_KEY);
    } catch (_) {}
  }
  function rememberedProvider() {
    try {
      const p = localStorage.getItem(PROVIDER_KEY);
      return KNOWN_PROVIDERS.indexOf(p) !== -1 ? p : null;
    } catch (_) {
      return null;
    }
  }
  // "Use my own signer" (#72): the user runs their own copy of the signer, with
  // their own Web3Auth project, and chose it in the widget. Kept for this site
  // only; the bridge then frames it instead of bunkerOrigin, without the site's
  // clientId. A page that writes this key itself gains nothing it couldn't do
  // with bunkerOrigin: Web3Auth starts only where the user's project allows.
  const OWN_SIGNER_KEY = 'nostr-bridge:signer';
  // How long the chosen signer has to answer before the bridge goes back to
  // the site's signer (a mistyped address, or the signer is down).
  const OWN_SIGNER_HELLO_MS = 15000;
  // The bar above the widget that says whose signer this is (#72).
  const OWN_SIGNER_BAR_ID = 'nostr-signer-own';
  const OWN_SIGNER_BAR_H = 26;
  function signerAddress(value) {
    if (typeof value !== 'string' || value.length > 200) return null;
    let url;
    try {
      url = new URL(value);
    } catch (_) {
      return null;
    }
    const host = url.hostname;
    const local =
      host === 'localhost' || host === '127.0.0.1' || host === '[::1]' || /\.localhost$/.test(host);
    if (url.username || url.password) return null;
    if (url.protocol !== 'https:' && !(url.protocol === 'http:' && local)) return null;
    return url.origin + (url.pathname === '/' ? '' : url.pathname.replace(/\/$/, ''));
  }
  function loadOwnSigner() {
    try {
      return signerAddress(localStorage.getItem(OWN_SIGNER_KEY));
    } catch (_) {
      return null;
    }
  }
  function saveOwnSigner(address) {
    try {
      if (address) localStorage.setItem(OWN_SIGNER_KEY, address);
      else localStorage.removeItem(OWN_SIGNER_KEY);
    } catch (_) {}
  }
  /** Back to the site's signer (#72): forget the choice and the session it made, and reload. */
  function forgetOwnSigner() {
    saveOwnSigner(null);
    clearSession();
    saveWnjPubkey(null);
    rememberProvider(null);
    global.location.reload();
  }
  function loadSession() {
    try {
      const s = localStorage.getItem(SESSION_KEY);
      return s ? JSON.parse(s) : null;
    } catch (_) {
      return null;
    }
  }

  // ── 2D size map [layout][state] ───────────────────────────────────────────────
  // Numeric values are converted to "Npx"; strings (e.g. "100%") are used as-is.
  const SIZE_MAP = {
    floating: {
      button: {
        // Single "Sign in" button — Web3Auth modal opens inside the iframe
        // Height hugs the ~40px button so the container's shadow outlines the
        // button itself rather than an empty box around it.
        standard: { w: 220, h: 56 },
        large_social_grid: { w: 220, h: 56 },
      },
      avatar: { w: 48, h: 48 },
      modal: { w: 420, h: 580 },
    },
    'in-place': {
      button: {
        standard: { w: '100%', h: '80px' },
        large_social_grid: { w: '100%', h: '80px' },
      },
      avatar: { w: '100%', h: '48px' },
      modal: { w: '100%', h: '580px' },
    },
  };

  function sizeOf(state) {
    const sizes = SIZE_MAP[config.layout === 'in-place' ? 'in-place' : 'floating'];
    if (state !== 'button') return sizes[state];
    return sizes.button[config.buttonSize] || sizes.button.standard;
  }

  const cssSize = (size) => (typeof size === 'number' ? `${size}px` : size);

  // The user's own signer (#72): the bar above the frame, except behind the
  // avatar (signed in, the owner's own choice). Returns the height it takes.
  function showOwnSignerBar(shown) {
    const bar = document.getElementById(OWN_SIGNER_BAR_ID);
    if (!bar) return 0;
    bar.style.display = shown ? 'flex' : 'none';
    return shown ? OWN_SIGNER_BAR_H : 0;
  }

  // Phones (#301): the open widget takes the screen's height, so what it shows
  // doesn't end below the fold while half the screen stays empty. dvh leaves
  // out the browser's bars; older browsers get vh.
  const NARROW = '(max-width: 599px)';
  const VH = window.CSS?.supports?.('height: 1dvh') ? 'dvh' : 'vh';
  const isNarrow = () => !!window.matchMedia?.(NARROW).matches;
  const fullHeight = () => `calc(100${VH} - 40px - env(safe-area-inset-bottom, 0px))`;
  let lastSize = null; // applySize's arguments, to apply again when the screen turns

  // The open widget's height: the signer's, else the screen's on a phone, else the default.
  function modalHeight(standard, height) {
    if (height) return height;
    return config.layout !== 'in-place' && isNarrow() ? fullHeight() : standard;
  }

  // height (px) optionally overrides the modal height; the signer sends it when it
  // shows extra UI alongside Web3Auth's sheet and needs a taller iframe.
  // card (px): how much of that height shows something, from the bottom; the
  // widget's shadow follows it, as the frame keeps its tallest height (#248).
  function applySize(state, height, card) {
    if (!containerEl) return;
    lastSize = [state, height, card];
    containerEl.classList.toggle('nss-card', !!card);
    if (card) containerEl.style.setProperty('--nss-card', `${card}px`);
    let dims = sizeOf(state);
    if (!dims) return;
    if (state === 'modal') dims = { w: dims.w, h: modalHeight(dims.h, height) };
    const barHeight = showOwnSignerBar(state !== 'avatar');
    if (typeof dims.h === 'number') dims = { w: dims.w, h: dims.h + barHeight };
    containerEl.style.width = cssSize(dims.w);
    containerEl.style.height = cssSize(dims.h);
    if (widgetOpen !== (state === 'modal')) {
      widgetOpen = state === 'modal';
      placeAbovePageDialogs();
    }
  }

  // ── DOM helpers ──────────────────────────────────────────────────────────────
  // The shadow is its own box behind the frame (#248). Not a filter on the
  // frame: the signer's click protection then counts it as not visible.
  function floatingStyles() {
    return [
      `#${CONTAINER_ID}::before {`,
      "  content: ''; position: absolute; left: 0; right: 0; bottom: 0; z-index: -1;",
      '  height: 100%; max-height: 100%; pointer-events: none;',
      '  border-radius: 12px; box-shadow: 0 4px 24px rgba(0,0,0,0.18);',
      '}',
      // Web3Auth's sheet has rounder top corners.
      `#${CONTAINER_ID}.nss-card::before {`,
      '  height: var(--nss-card); border-radius: 30px 30px 12px 12px;',
      '  transition: height 0.15s linear;',
      '}',
      `#${IFRAME_ID} { border-radius: 12px; }`,
      // The bar of the user's own signer tops the whole frame.
      '#' +
        CONTAINER_ID +
        '.nss-own { overflow: hidden; box-shadow: 0 4px 24px rgba(0,0,0,0.18); }',
      `#${CONTAINER_ID}.nss-own::before { content: none; }`,
      `#${CONTAINER_ID}.nss-own #${IFRAME_ID} { border-radius: 0; }`,
    ].join('\n');
  }

  const FLOATING_CONTAINER = [
    '  position: fixed; border-radius: 12px;',
    '  bottom: calc(24px + env(safe-area-inset-bottom, 0px)); right: 24px;',
    '  max-width: calc(100vw - 32px);', // clamp on narrow screens
    '  max-height: calc(100vh - 32px);', // ...and short ones
    '  max-height: calc(100dvh - 32px);', // without the browser's bars, where known
  ].join('\n');

  function injectStyles() {
    if (document.getElementById('nostr-bridge-styles')) return;
    const style = document.createElement('style');
    style.id = 'nostr-bridge-styles';
    const isFloating = config.layout !== 'in-place';
    style.textContent = [
      // The container is a <dialog> (#257): undo the browser's dialog styles.
      `#${CONTAINER_ID} {`,
      '  inset: auto; margin: 0; padding: 0; color: inherit;',
      isFloating ? FLOATING_CONTAINER : '  position: relative; overflow: hidden;',
      '  z-index: 8999;', // below WNJ modal (9000) so WNJ always floats above
      // Material's standard easing, a little longer: steps of the sign-in
      // change the height, and a quick plain ease read as bouncing (#212).
      '  transition: width 0.3s cubic-bezier(0.2, 0, 0, 1), height 0.3s cubic-bezier(0.2, 0, 0, 1);',
      '  border: none;',
      '  background: transparent;',
      '}',
      isFloating ? floatingStyles() : '',
      // Above a page's modal dialog, while the widget is open (#257).
      `#${CONTAINER_ID}.nss-top {`,
      FLOATING_CONTAINER,
      '  overflow: visible;',
      '}',
      `#${CONTAINER_ID}::backdrop { background: transparent; }`,
      `#${IFRAME_ID} {`,
      '  width: 100%; height: 100%;',
      '  border: none; background: transparent; display: block;',
      // The frame's color-scheme must match its document's, which is always
      // normal (also in the dark theme, #168): otherwise Chrome paints an
      // opaque backdrop behind the (transparent) signer, turning the button
      // into a box. Without this the frame would inherit a dark page's.
      '  color-scheme: normal;',
      '}',
      // The user's own signer (#72): a bar above the frame, from the bridge
      // itself, so it shows even if that signer is old, broken or hostile.
      `#${CONTAINER_ID}.nss-own { display: flex; flex-direction: column; }`,
      `#${CONTAINER_ID}.nss-own #${IFRAME_ID} { flex: 1; height: auto; min-height: 0; }`,
      `#${OWN_SIGNER_BAR_ID} {`,
      `  flex: none; height: ${OWN_SIGNER_BAR_H}px; box-sizing: border-box;`,
      '  display: flex; align-items: center; gap: 6px; padding: 0 10px;',
      '  font: 12px/1 system-ui, -apple-system, sans-serif;',
      '  background: #fff4d6; color: #5c4400;',
      '}',
      '#' +
        OWN_SIGNER_BAR_ID +
        ' span { flex: 1; min-width: 0; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }',
      `#${OWN_SIGNER_BAR_ID} button {`,
      '  flex: none; padding: 0; border: none; background: none; font: inherit; font-weight: 600;',
      '  color: inherit; text-decoration: underline; cursor: pointer; white-space: nowrap;',
      '}',
    ].join('\n');
    document.head.appendChild(style);
  }

  // ── Light or dark (#168) ─────────────────────────────────────────────────────
  // The page's choice (theme: "light" | "dark", or NostrBridge.setTheme), or by
  // default the system setting. The widget follows it through its colours only:
  // the frame and the signer's document both keep color-scheme: normal, so they
  // never differ (Chrome would paint an opaque backdrop behind the widget), also
  // with a signer that doesn't know themes (#72).
  const darkQuery =
    typeof global.matchMedia === 'function'
      ? global.matchMedia('(prefers-color-scheme: dark)')
      : null;
  const THEMES = ['auto', 'light', 'dark'];
  let pendingTheme = null; // setTheme() before init()

  function resolvedTheme() {
    if (config.theme === 'light' || config.theme === 'dark') return config.theme;
    return darkQuery && darkQuery.matches ? 'dark' : 'light';
  }

  function applyTheme() {
    if (iframeReady) {
      try {
        postToIframe({ type: 'THEME', theme: resolvedTheme() });
      } catch (_) {
        // not ready: the address it loads with already has the theme
      }
    }
  }

  /** "auto", "light" or "dark": the widget's theme, also after init(). */
  function setTheme(theme) {
    if (THEMES.indexOf(theme) === -1)
      throw new Error(
        `nostr-bridge: theme must be "auto", "light" or "dark" (got ${JSON.stringify(theme)})`
      );
    if (!initialized) {
      pendingTheme = theme;
      return;
    }
    config.theme = theme;
    applyTheme();
  }

  // The signer's address carries the page's options; empty ones are left out.
  function pageParams() {
    return {
      clientId: config.clientId,
      layout: config.layout || 'floating',
      buttonSize: config.buttonSize || 'standard',
      parentOrigin: global.location.origin,
      protocol: String(PROTOCOL_VERSION),
      // Only sent to turn the link off, so signers default to showing it.
      poweredBy: config.poweredBy === false && '0',
      // A language code only: the signer shows it if it has that language.
      locale:
        typeof config.locale === 'string' &&
        /^[A-Za-z]{2,3}([-_][A-Za-z0-9]{2,8})*$/.test(config.locale) &&
        config.locale,
      // Light or dark, resolved here: the signer follows it (#168).
      theme: resolvedTheme(),
      // The permission groups the app needs (#286): names only, the signer
      // checks them against its own groups and words the question itself.
      permissions: permissionsParam(config.permissions),
      // "More" in the profile panel (#221), in the signer's words.
      appSettings: config.appSettings === true && '1',
    };
  }

  // ["chats", "sync"] or "chats,sync" (also NIP-46 perms like "sign_event:13"),
  // as one comma-separated parameter; anything else is left out.
  function permissionsParam(value) {
    const list = typeof value === 'string' ? value.split(',') : Array.isArray(value) ? value : [];
    const valid = list
      .filter((p) => typeof p === 'string')
      .map((p) => p.trim())
      .filter((p) => /^[A-Za-z0-9_:]{1,40}$/.test(p))
      .slice(0, 20);
    return valid.length > 0 && valid.join(',');
  }

  // The page remembers a sign-in through the signer here (its saved session):
  // after the browser forgot it (Safari quits it), the widget says "Sign in
  // again". Only a label: the signer still checks everything itself.
  // With a remembered provider (#149) it offers "Continue with Google".
  function returningParams() {
    const saved = loadSession();
    const provider = rememberedProvider();
    return {
      returning: ((saved && saved.mode === MODE_IFRAME) || provider) && '1',
      provider: provider,
    };
  }

  function signInParams() {
    return {
      nostrOnly: config.nostrOnly && '1',
      // Sites with their own clientId: whether users may use their global account.
      globalLogin: ['off', 'require'].indexOf(config.globalLogin) !== -1 && config.globalLogin,
      // The user's own signer (#72): it offers the way back to the site's signer.
      ownSigner: config._ownSigner && '1',
      // The only choice a page has over the sign-in window: the signer's own buttons (#113).
      signInUi: config.signInUi === 'buttons' && 'buttons',
      // Tells the signer to offer a Nostr signer in its sign-in chooser; picking
      // it posts OPEN_NOSTR_SIGNER back so we open window.nostr.js or ask the
      // extension. "extension" changes the option's label.
      nostrSigner: wnjNostr && (wnjNostr === nativeNostrRef ? 'extension' : '1'),
    };
  }

  // What the frame's address said about a remembered sign-in, sent again once
  // it has loaded (#277): Safari, and sometimes Chrome, reloads a restored
  // tab's frame at its earlier address (the first visit, signed out), so the
  // widget said "Sign in" where it should say "Sign in again".
  let frameReturning = null;

  function buildIframeSrc() {
    const base = config.bunkerOrigin.replace(/\/$/, '');
    const url = new URL(`${base}/signer.html`);
    frameReturning = returningParams();
    const params = Object.assign(pageParams(), frameReturning, signInParams());
    Object.keys(params).forEach((key) => {
      if (params[key]) url.searchParams.set(key, params[key]);
    });
    return url.toString();
  }

  function injectIframe() {
    if (document.getElementById(CONTAINER_ID)) return;

    injectStyles();

    // A <dialog>, shown as a plain box: while the widget is open, it can go
    // above a modal dialog of the page, without moving (and so reloading)
    // the iframe (#257).
    containerEl = document.createElement('dialog');
    containerEl.id = CONTAINER_ID;
    containerEl.setAttribute('aria-label', 'Nostr signer');
    containerEl.setAttribute('open', ''); // not show(): that would take the page's focus
    containerEl.addEventListener('cancel', (e) => e.preventDefault()); // Escape
    // A phone turned to landscape, or a window made wider: the open widget's height follows (#301).
    window.matchMedia?.(NARROW).addEventListener?.('change', () => {
      if (widgetOpen && lastSize) applySize(...lastSize);
    });
    containerEl.addEventListener('close', () => {
      if (!containerEl.open) containerEl.setAttribute('open', '');
    });
    // Start at the correct size for the current auth state so there is no
    // flash-of-button when a cached session is already set.
    applySize(authState === 'loggedIn' ? 'avatar' : 'button');

    iframeEl = document.createElement('iframe');
    iframeEl.id = IFRAME_ID;
    iframeEl.src = buildIframeSrc();
    iframeEl.title = 'Nostr Signer';

    // allow-same-origin: required so event.origin is not "null" inside the iframe.
    // allow-popups-to-escape-sandbox: required for Web3Auth's OAuth popup flow.
    // This means popups opened by the iframe inherit the iframe's origin context.
    // allow-downloads: the key backup file (Back up your key).
    iframeEl.setAttribute(
      'sandbox',
      'allow-scripts allow-same-origin allow-popups allow-popups-to-escape-sandbox allow-forms allow-downloads'
    );
    // publickey-credentials-*: signer passkeys for the Evolustr Signer API.
    // Browsers that still refuse them in an iframe get a popup on the signer's
    // origin, opened from a click inside the signer.
    iframeEl.setAttribute(
      'allow',
      'clipboard-write; publickey-credentials-get; publickey-credentials-create'
    );
    iframeEl.setAttribute('referrerpolicy', 'origin');

    // Guard RPC dispatch until the iframe document has finished loading
    iframeEl.addEventListener('load', () => {
      iframeReady = true;
      resolveIframeLoaded();
      applyTheme(); // it may have changed since the frame's address was built (#244)
    });

    if (config._ownSigner) {
      // Whose signer this is, and the way back, drawn by the bridge (#72): a
      // shared browser's next user sees it, and it works whatever that signer does.
      const bar = document.createElement('div');
      bar.id = OWN_SIGNER_BAR_ID;
      const label = document.createElement('span');
      label.textContent = `Signer: ${new URL(config.bunkerOrigin).host}`;
      label.title = `Chosen on this device: ${config.bunkerOrigin}`;
      const back = document.createElement('button');
      back.type = 'button';
      back.textContent = "Use site's";
      back.title = "Use this site's signer again";
      back.addEventListener('click', forgetOwnSigner);
      bar.appendChild(label);
      bar.appendChild(back);
      containerEl.classList.add('nss-own');
      containerEl.appendChild(bar);
      applySize(authState === 'loggedIn' ? 'avatar' : 'button');
    }
    containerEl.appendChild(iframeEl);

    if (config.layout === 'in-place' && config.mountSelector) {
      const mount = document.querySelector(config.mountSelector);
      (mount || document.body).appendChild(containerEl);
    } else {
      document.body.appendChild(containerEl);
    }

    // WNJ mode: iframe is always shown; it will display the WNJ user's profile
    // once the bridge sends it a WNJ_SESSION message after AUTH_STATE arrives.
  }

  // ── postMessage helpers ──────────────────────────────────────────────────────
  function iframeWindow() {
    return iframeEl ? iframeEl.contentWindow : null;
  }

  function postToIframe(msg) {
    if (!iframeReady)
      throw new Error(
        'nostr-bridge: iframe not ready yet (was NostrBridge.init() called and the page body loaded?)'
      );
    const cw = iframeWindow();
    if (!cw) throw new Error('nostr-bridge: iframe not available');
    const target = resolvedOrigin || config.bunkerOrigin;
    cw.postMessage(msg, target);
  }

  // ── Auth-state notifications ─────────────────────────────────────────────────
  // Every auth change goes out three ways: the AUTH_STATE MessageEvent
  // (origin === "", kept for existing consumers), a "nostr-bridge:auth"
  // CustomEvent, and NostrBridge.onAuthChange callbacks. The last two only fire
  // when the state actually changes.
  // A saved Web3Auth session didn't come back (expired, or the signer has no
  // Web3Auth for this page): show the page signed out.
  function endSessionRestore() {
    if (!sessionRestoreProtect) return; // already cleared by AUTH_SUCCESS
    sessionRestoreProtect = false;
    authState = 'loggedOut';
    currentPubkey = null;
    clearSession();
    applySize('button');
    emitAuthState(false, null);
  }

  function emitAuthState(loggedIn, pubkey) {
    loggedIn = !!loggedIn;
    pubkey = loggedIn ? pubkey || null : null;
    global.dispatchEvent(
      new MessageEvent('message', {
        data: { type: 'AUTH_STATE', loggedIn: loggedIn, pubkey: pubkey },
      })
    );
    if (lastAuth && lastAuth.loggedIn === loggedIn && lastAuth.pubkey === pubkey) return;
    lastAuth = { loggedIn: loggedIn, pubkey: pubkey };
    global.dispatchEvent(
      new CustomEvent('nostr-bridge:auth', {
        detail: { loggedIn: loggedIn, pubkey: pubkey },
      })
    );
    authListeners.forEach((cb) => {
      callAuthListener(cb, lastAuth);
    });
  }

  function callAuthListener(cb, state) {
    try {
      cb({ loggedIn: state.loggedIn, pubkey: state.pubkey });
    } catch (err) {
      console.error('nostr-bridge: onAuthChange callback threw', err);
    }
  }

  function onAuthChange(cb) {
    if (typeof cb !== 'function') throw new Error('nostr-bridge: onAuthChange expects a function');
    authListeners.add(cb);
    // Hand over the current state right away, so a restored session that was
    // announced before subscribing is not missed.
    if (lastAuth) callAuthListener(cb, lastAuth);
    return function unsubscribe() {
      authListeners.delete(cb);
    };
  }

  // Signs out of a window.nostr.js / extension session: only the bridge's
  // routing changes, the extension or bunker itself stays connected.
  function logoutWnj() {
    forgetExtensionCalls();
    wnjConnectedPubkey = null;
    saveWnjPubkey(null);
    if (activeMode === MODE_WNJ) {
      activeMode = MODE_IFRAME;
      authState = 'loggedOut';
      currentPubkey = null;
      clearSession();
      applySize('button');
      emitAuthState(false, null);
    }
    // Tell the iframe to reset to login view.
    const cw = iframeWindow();
    if (cw) cw.postMessage({ type: 'WNJ_DISCONNECT' }, config._bunkerMessageOrigin);
  }

  // ── Messages from the signer ─────────────────────────────────────────────────
  const textOr = (value, fallback) => (typeof value === 'string' ? value : fallback);

  /** A number between min and max, rounded; undefined for anything else. */
  const roundedWithin = (value, min, max) =>
    typeof value === 'number' && value >= min && value <= max ? Math.round(value) : undefined;

  function stopAuthStateTimer() {
    if (!authStateTimer) return;
    clearTimeout(authStateTimer);
    authStateTimer = null;
  }

  // If WNJ mode is active and the iframe reports no session, that is expected:
  // the iframe's Web3Auth has none, but WNJ is still handling signing. Don't let
  // the iframe's bootstrap "not connected" override the WNJ session; show the
  // WNJ user's Nostr profile inside the iframe.
  function showWnjProfile() {
    const cw = iframeWindow();
    if (cw && currentPubkey) {
      cw.postMessage({ type: 'WNJ_SESSION', pubkey: currentPubkey }, config._bunkerMessageOrigin);
    }
    applySize('avatar');
    if (extensionQuiet) tellExtensionQuiet(true); // it was busy starting
    flushQueue();
  }

  // Logging out of the user's own signer ends the choice (#72): the next
  // person on a shared browser gets the site's signer. True when it did.
  function leftOwnSigner(loggedIn) {
    if (!config._ownSigner || activeMode !== MODE_IFRAME) return false;
    if (loggedIn) ownSignerSignedIn = true;
    if (loggedIn || !ownSignerSignedIn) return false;
    console.info("nostr-bridge: signed out of the user's own signer; back to the site's signer.");
    forgetOwnSigner();
    return true;
  }

  // The signer's check that this page embeds it, where the browser can't tell
  // it (Firefox, #67): answer with its nonce, to its origin only.
  function onSignerPing(data, event) {
    if (typeof data.nonce === 'string')
      event.source.postMessage({ type: 'SIGNER_PONG', nonce: data.nonce }, event.origin);
  }

  // The iframe said who is signed in there: a pubkey, or null for nobody.
  function noteSignerSession(pubkey) {
    resolveIframeAnswered();
    setSignerSession(pubkey || null);
    stopAuthStateTimer();
  }

  // Whether the page stays signed in although the iframe reports no session.
  function keepsSession() {
    if (activeMode === MODE_WNJ) {
      showWnjProfile();
      return true;
    }
    // While sessionRestoreProtect is set (MODE_IFRAME session restore pending),
    // block ALL AUTH_STATE:false from the iframe.  The flag is cleared by
    // AUTH_SUCCESS (session confirmed) or a timeout (session expired).
    // This prevents multiple Web3Auth bootstrap false-readings from flashing
    // the portal to disconnected before the iframe finishes initialising.
    if (!sessionRestoreProtect || activeMode !== MODE_IFRAME) return false;
    flushQueue();
    return true;
  }

  // The iframe's auth state ends WNJ mode. Not called while in WNJ mode: its
  // routing must not be overridden by the iframe echoing back its own
  // loggedIn:true after receiving a WNJ_SESSION message.
  function showIframeMode() {
    activeMode = MODE_IFRAME;
    if (containerEl) containerEl.style.display = ''; // restore iframe if WNJ was hiding it
  }

  function onAuthState(data) {
    noteSignerSession(data.loggedIn && data.pubkey);
    if (data.loggedIn) sessionRestoreProtect = false;
    // The signer's restore is over and found nothing (`settled`, #277): Safari
    // wiped its storage, or the session expired. End the wait now instead of
    // holding the widget at avatar size, over a login button, for 10 s.
    else if (data.settled === true && sessionRestoreProtect && activeMode === MODE_IFRAME)
      return endSessionRestore();
    else if (keepsSession()) return;
    if (!leftOwnSigner(data.loggedIn)) applyAuthState(data);
  }

  function applyAuthState(data) {
    authState = data.loggedIn ? 'loggedIn' : 'loggedOut';
    currentPubkey = data.pubkey || null;
    if (activeMode !== MODE_WNJ) showIframeMode();
    if (!data.loggedIn) clearSession(); // user logged out — clear cached session
    applySize(data.loggedIn ? 'avatar' : 'button'); // also controls WNJ button visibility
    // Notify the portal page so it can update its UI automatically.
    emitAuthState(data.loggedIn, data.pubkey || null);
    flushQueue();
  }

  function onAuthSuccess(data) {
    // On reload, if WNJ was the last active login (#307), keep WNJ active and
    // tell the iframe so its restored Web3Auth accounts stay in the switcher.
    if (data.restored === true && activeMode === MODE_WNJ && wnjConnectedPubkey) {
      noteSignerSession(wnjConnectedPubkey);
      showWnjProfile();
      return;
    }
    noteSignerSession(data.pubkey);
    if (config._ownSigner) ownSignerSignedIn = true; // its log out ends the choice (#72)
    sessionRestoreProtect = false; // iframe confirmed the session — stop blocking
    authState = 'loggedIn';
    currentPubkey = data.pubkey;
    saveSession(data.pubkey, MODE_IFRAME);
    activeMode = MODE_IFRAME; // user authenticated via iframe OAuth
    applySize('avatar'); // also hides WNJ button
    // Tell the iframe if an external signer is also connected in the background (#307).
    if (data.restored === true && wnjConnectedPubkey) {
      const cw = iframeWindow();
      if (cw) {
        cw.postMessage(
          { type: 'WNJ_SESSION', pubkey: wnjConnectedPubkey, active: false },
          config._bunkerMessageOrigin
        );
      }
    }
    flushQueue();
    // Notify the portal page so it can update its UI automatically.
    emitAuthState(true, data.pubkey);
  }

  // User switched back to the connected extension or bunker in the widget (#307).
  function onUseWnj() {
    if (!wnjNostr || !wnjConnectedPubkey) return;
    activeMode = MODE_WNJ;
    authState = 'loggedIn';
    currentPubkey = wnjConnectedPubkey;
    sessionRestoreProtect = false;
    saveSession(wnjConnectedPubkey, MODE_WNJ);
    applySize('avatar');
    flushQueue();
    emitAuthState(true, wnjConnectedPubkey);
  }

  // "Use my own signer" / "Use this site's signer" in the widget (#72): kept
  // for this site, then the page reloads with that signer. The address is
  // checked again here; an invalid one changes nothing.
  function onUseSigner(data) {
    const address = data.url === null ? null : signerAddress(data.url);
    if (data.url !== null && !address) {
      console.warn('nostr-bridge: ignoring an invalid signer address from the signer.');
      return;
    }
    saveOwnSigner(address);
    clearSession(); // the session belonged to the other signer
    saveWnjPubkey(null);
    rememberProvider(null);
    global.location.reload();
  }

  function onWnjLogout(data) {
    wnjConnectedPubkey = null;
    saveWnjPubkey(null);
    // WNJ's own Disconnect lives on its pill, which we hide, so forget its
    // bunker here; otherwise the next page load would auto-reconnect it.
    // An extension stays connected: only the bridge's routing changes.
    if (wnjNostr && wnjNostr !== nativeNostrRef) {
      try {
        localStorage.removeItem('wnj:bunkerPointer');
      } catch (_) {}
    }
    // Switching directly to a remaining Web3Auth account in the iframe (#307):
    // skip emitting loggedOut so the app only sees the new pubkey via AUTH_SUCCESS.
    if (data && data.keepSession === true) {
      activeMode = MODE_IFRAME;
      return;
    }
    // Explicit user-initiated disconnect from the WNJ profile widget.
    // Bypass the pointer-presence check in _wnjDoDisconnect — the pointer
    // may still be present because the extension is still connected, but
    // the user explicitly chose to disconnect the profile.
    logoutWnj();
  }

  // ── An extension that doesn't answer (#327) ──────────────────────────────────
  // Calls to it have no time limit: the user may be reading its prompt. When it
  // has answered none for a while, the widget says so and offers other sign-ins.
  function tellExtensionQuiet(quiet) {
    extensionQuiet = quiet;
    const cw = iframeWindow();
    if (cw) cw.postMessage({ type: 'EXTENSION_QUIET', quiet }, config._bunkerMessageOrigin);
  }

  function watchExtensionCalls() {
    clearTimeout(extensionTimer);
    extensionTimer = extensionCalls.size
      ? setTimeout(() => tellExtensionQuiet(true), EXTENSION_QUIET_MS)
      : null;
  }

  function forgetExtensionCalls() {
    extensionCalls.clear();
    watchExtensionCalls();
    if (extensionQuiet) tellExtensionQuiet(false);
  }

  /** Runs a call to wnjNostr; if that is the extension, notices when it goes unanswered. */
  function askWnj(call, nostr = wnjNostr) {
    const answer = call(nostr);
    if (nostr !== nativeNostrRef) return answer;
    const token = {};
    const answered = () => {
      if (!extensionCalls.delete(token)) return; // logged out since
      watchExtensionCalls(); // it answers: the others get their full time again
      if (extensionQuiet) tellExtensionQuiet(false);
    };
    extensionCalls.add(token);
    if (!extensionQuiet && extensionCalls.size === 1) watchExtensionCalls();
    Promise.resolve(answer).then(answered, answered);
    return answer;
  }

  // "Keep waiting": the notice comes back only for a request made after this.
  function onKeepWaiting() {
    extensionCalls.clear();
    watchExtensionCalls();
    extensionQuiet = false;
  }

  // "Sign in another way": the page reloads without the extension.
  function onSkipExtension() {
    if (!nativeNostrRef) return;
    try {
      localStorage.setItem(SKIP_EXTENSION_KEY, String(Date.now()));
    } catch (_) {}
    clearSession();
    saveWnjPubkey(null);
    global.location.reload();
  }

  function onOpenNostrSigner() {
    // User picked "Nostr signer or bunker" in the signer's sign-in chooser.
    if (wnjNostr && activeMode !== MODE_WNJ) {
      wnjGetPublicKey().catch(() => {
        /* user cancelled */
      });
    }
  }

  // Extension and bunker sign-in keep working after a failed login (key export
  // off, or shared sign-in paused).
  const RECOVERABLE_ERRORS = ['LOGIN_FAILED', 'KEY_EXPORT_OFF', 'SHARED_SIGN_IN_PAUSED'];

  function endSignIn(error) {
    signerError = error;
    // Setup failed before the iframe reported AUTH_STATE: fail queued calls
    // now with the real cause instead of after the AUTH_STATE timeout. Not
    // when window.nostr.js is loaded — users can still sign in through it.
    if (authState !== 'unknown' || wnjNostr) return;
    authState = 'loggedOut';
    flushQueue();
    emitAuthState(false, null);
  }

  function onSignerError(data) {
    const code = textOr(data.code, 'SIGNER_ERROR');
    const message = textOr(data.message, '');
    const hint = SIGNER_ERROR_HINTS[code] || '';
    console.error(
      'nostr-bridge: signer error ' +
        code +
        ': ' +
        message +
        (hint ? `\n→ ${hint}` : '') +
        '\nDocs: ' +
        DOCS_URL
    );
    if (RECOVERABLE_ERRORS.indexOf(code) === -1)
      endSignIn(`nostr-bridge: signer error ${code}: ${message}`);
    global.dispatchEvent(
      new MessageEvent('message', {
        data: { type: 'SIGNER_ERROR', code: code, message: message, hint: hint },
      })
    );
  }

  function explainNoClientId(oauth) {
    if (oauth === 'shared')
      console.info(
        "nostr-bridge: no clientId, so Google/Apple/X sign-in goes through the signer's " +
          'shared project: every site using it gives a user the same npub. It is free while ' +
          'donations cover it and may be limited or become paid. Pass your own clientId ' +
          'for keys of your own, or nostrOnly: true to turn it off (pages without a clientId ' +
          'were Nostr-only before shared sign-in). Docs: ' +
          DOCS_URL
      );
    else
      console.warn(
        'nostr-bridge: no clientId, so Google/Apple/X sign-in is off; users sign in with a ' +
          'Nostr extension or bunker. To offer social login, pass your Web3Auth client ID. ' +
          'Docs: ' +
          DOCS_URL
      );
  }

  function onSignerHello(data) {
    signerHello = true;
    // Its app is listening now; its address may be stale (#277).
    const cw = iframeWindow();
    if (cw && frameReturning)
      cw.postMessage(
        {
          type: 'RETURNING',
          returning: frameReturning.returning === '1',
          provider: frameReturning.provider || null,
        },
        config._bunkerMessageOrigin
      );
    // Signers older than the handshake never send it; they speak protocol 1.
    if (data.protocol !== PROTOCOL_VERSION)
      console.warn(
        'nostr-bridge: signer speaks protocol ' +
          data.protocol +
          ', this script ' +
          PROTOCOL_VERSION +
          '.\n→ ' +
          SIGNER_ERROR_HINTS.PROTOCOL_UNSUPPORTED
      );
    // Which Google/Apple/X sign-in the page gets: "own" clientId, the
    // signer's "shared" project, or "none". Signers older than shared mode
    // don't say; for them it follows from the clientId.
    const oauth = data.oauth || (config.clientId ? 'own' : 'none');
    if (!config.clientId && !config.nostrOnly) explainNoClientId(oauth);
    // A saved Web3Auth session can't come back without Web3Auth.
    if (oauth === 'none' && activeMode === MODE_IFRAME) endSessionRestore();
  }

  function onSignerWarning(data) {
    const code = textOr(data.code, 'SIGNER_WARNING');
    const message = textOr(data.message, '');
    const hint = SIGNER_WARNING_HINTS[code] || '';
    console.warn(`nostr-bridge: signer warning ${code}: ${message}${hint ? `\n→ ${hint}` : ''}`);
  }

  function onResize(data) {
    // Validate state before applying to prevent unexpected size changes
    if (!['button', 'avatar', 'modal'].includes(data.state)) return;
    // While session restore is pending, don't let the iframe's login view
    // shrink the container.  AUTH_STATE:false is already blocked by
    // sessionRestoreProtect; RESIZE:button must be blocked for the same
    // reason — otherwise the widget visually shows the login button while
    // the host app still shows the user as logged in (from savedSession).
    // The 10-second safety timer is responsible for the final transition.
    if (sessionRestoreProtect && data.state === 'button') return;
    const height = roundedWithin(data.height, 200, 1200);
    const card = height && roundedWithin(data.card, 100, height);
    applySize(data.state, height, card);
  }

  // The signer queued a request for the user's confirmation: stop its timeout,
  // since reading the prompt can take longer than RPC_TIMEOUT_MS. The request
  // then waits for Approve or Reject (logout rejects it). Uses requestId, not
  // id, so bridges that predate this message ignore it.
  function onConfirmPending(data) {
    const pending = pendingRequests[data.requestId];
    if (pending) clearTimeout(pending.timer);
  }

  // ── Above the page's modal dialogs (#257, #317) ──────────────────────────────
  // A page's modal <dialog> makes the rest of the page inert, the widget too,
  // so a question the signer asks can't be answered. While the widget is open
  // (a question, sign-in, the profile), it becomes a modal dialog itself, on
  // top; then a plain box again.
  // The dialog can be anywhere, also in a shadow root this script can't look
  // into. So a probe in the widget tells whether the widget is inert: then a
  // click doesn't find it, whatever else is over it. No event tells when a
  // dialog in a shadow root opens, so it's checked while the widget is open.
  const DIALOG_CHECK_MS = 250;
  let widgetOpen = false;
  let dialogTimer = null;
  let probeEl = null;
  let coveringDialogs = []; // the page's modal dialogs found when the widget went on top
  let raiseFailed = false; // going on top didn't help: not again until the widget reopens

  function placeAbovePageDialogs() {
    if (widgetOpen && !dialogTimer) {
      dialogTimer = setInterval(checkPageDialogs, DIALOG_CHECK_MS);
    } else if (!widgetOpen && dialogTimer) {
      clearInterval(dialogTimer);
      dialogTimer = null;
      raiseFailed = false;
    }
    checkPageDialogs();
  }

  function checkPageDialogs() {
    if (!containerEl?.isConnected || typeof containerEl.showModal !== 'function') return;
    let onTop = false;
    try {
      onTop = containerEl.matches(':modal');
    } catch (_) {
      return; // no :modal in this browser
    }
    showProbe(widgetOpen);
    // Dialogs in a closed shadow root aren't found: then on top until the widget closes.
    const gone = coveringDialogs.length > 0 && !coveringDialogs.some(isOpenModal);
    if (onTop && (!widgetOpen || gone)) {
      leaveTop();
      onTop = false;
    }
    // Also when on top: a dialog the page opened since is above it.
    if (!widgetOpen || raiseFailed || !isInert()) return;
    coveringDialogs = modalDialogsIn(document).filter((d) => d !== containerEl);
    containerEl.close();
    containerEl.classList.add('nss-top');
    containerEl.showModal();
    if (!isInert()) return;
    raiseFailed = true;
    leaveTop();
  }

  function leaveTop() {
    coveringDialogs = [];
    containerEl.close();
    containerEl.classList.remove('nss-top');
    containerEl.setAttribute('open', '');
  }

  // One pixel in the page's corner, behind the iframe, so it never counts as
  // something over the signer. Inert exactly when the widget is.
  function showProbe(on) {
    if (!on) {
      probeEl?.remove();
      return;
    }
    if (!probeEl) {
      probeEl = document.createElement('div');
      probeEl.setAttribute('aria-hidden', 'true');
      probeEl.style.cssText =
        'position: fixed; left: 0; top: 0; width: 1px; height: 1px; z-index: -1;' +
        ' visibility: visible; pointer-events: auto;';
    }
    if (probeEl.parentNode !== containerEl) containerEl.appendChild(probeEl);
  }

  function isInert() {
    const box = probeEl.getBoundingClientRect();
    const x = box.left + box.width / 2;
    const y = box.top + box.height / 2;
    // Not rendered or out of view: a click can't tell.
    if (!box.width || x < 0 || y < 0 || x >= innerWidth || y >= innerHeight) return false;
    return !probeEl.getRootNode().elementsFromPoint(x, y).includes(probeEl);
  }

  const isOpenModal = (dialog) => dialog.isConnected && dialog.matches(':modal');

  // The open modal dialogs of a document or shadow root, also in the open
  // shadow roots inside it.
  function modalDialogsIn(root) {
    const found = Array.from(root.querySelectorAll('dialog:modal'));
    root.querySelectorAll('*').forEach((el) => {
      if (el.shadowRoot) found.push(...modalDialogsIn(el.shadowRoot));
    });
    return found;
  }

  // The user clicked "More" (#221). The page shows its own panel; the
  // widget is still open here, so its place is where the user is looking.
  function onOpenAppSettings() {
    if (config.appSettings !== true || !containerEl) return;
    global.dispatchEvent(
      new CustomEvent('nostr-bridge:app-settings', { detail: containerEl.getBoundingClientRect() })
    );
  }

  // NIP-46 RPC responses
  function onRpcResponse(data) {
    const pending = pendingRequests[data.id];
    if (!pending) return;
    clearTimeout(pending.timer);
    delete pendingRequests[data.id];
    data.error ? pending.reject(new Error(data.error)) : pending.resolve(data.result);
  }

  // A Map, so a type like "constructor" finds nothing.
  const MESSAGE_HANDLERS = new Map([
    ['SIGNER_PING', onSignerPing],
    ['AUTH_STATE', onAuthState],
    ['AUTH_SUCCESS', onAuthSuccess],
    ['USE_SIGNER', onUseSigner],
    ['USE_WNJ', onUseWnj],
    ['SIGN_IN_PROVIDER', (data) => rememberProvider(data.provider)], // null (log out) or an unknown value forgets it
    ['WNJ_LOGOUT', onWnjLogout],
    ['OPEN_NOSTR_SIGNER', onOpenNostrSigner],
    ['KEEP_WAITING', onKeepWaiting],
    ['SKIP_EXTENSION', onSkipExtension],
    ['SIGNER_ERROR', onSignerError],
    ['SIGNER_HELLO', onSignerHello],
    ['EVOLUSTR_SIGN', signForSigner],
    ['SIGNER_WARNING', onSignerWarning],
    ['RESIZE', onResize],
    ['CONFIRM_PENDING', onConfirmPending],
    ['OPEN_APP_SETTINGS', onOpenAppSettings],
  ]);

  // Only messages from our own iframe, on the origin it first spoke from.
  function isFromSigner(event) {
    // Reject null origins unconditionally (sandboxed contexts without allow-same-origin)
    if (!event.origin || event.origin === 'null') return false;
    // Pin the origin on first contact; all future messages must match.
    // Use _bunkerMessageOrigin (bare scheme+host+port) because browsers strip
    // the path from event.origin even when the iframe URL includes one.
    if (event.origin !== (resolvedOrigin || config._bunkerMessageOrigin)) return false;
    resolvedOrigin = event.origin;
    // Source check: only messages from our specific iframe contentWindow
    return event.source === iframeWindow();
  }

  function onMessage(event) {
    if (!isFromSigner(event)) return;
    const data = event.data;
    if (!data || typeof data !== 'object') return;

    const handle = MESSAGE_HANDLERS.get(data.type);
    if (handle) handle(data, event);
    else if (data.id !== undefined) onRpcResponse(data);
  }

  // Callers usually hit this by calling window.nostr before the user signed in,
  // so say how sign-in happens rather than just that it has not.
  function notLoggedInError() {
    return new Error(
      signerError ||
        'nostr-bridge: user is not logged in. The user signs in by clicking the ' +
          "nostr-bridge widget's Sign in button; listen for the AUTH_STATE message " +
          'event to know when they have. Docs: ' +
          DOCS_URL
    );
  }

  // ── Queue management ─────────────────────────────────────────────────────────
  function flushQueue() {
    authKnownWaiters.splice(0).forEach((resume) => {
      resume();
    });
    const queue = pendingQueue.splice(0);
    for (const item of queue) {
      if (authState === 'loggedIn') {
        dispatchRpc(item.method, item.params).then(item.resolve).catch(item.reject);
      } else {
        item.reject(notLoggedInError());
      }
    }
  }

  // ── Evolustr: calls go to the signer iframe in every mode ────────────────────
  // With an extension or bunker, the iframe learns the user from WNJ_SESSION,
  // which may arrive after the page is ready: wait until the iframe reports the
  // session for the current user before forwarding.
  function setSignerSession(pubkey) {
    signerSession = pubkey;
    if (!pubkey || pubkey !== currentPubkey) return;
    const waiters = signerSessionWaiters.splice(0);
    waiters.forEach((w) => {
      w.resolve();
    });
  }

  function whenSignerHasSession() {
    return new Promise((resolve, reject) => {
      if (authState === 'loggedOut') return reject(notLoggedInError());
      if (signerSession && signerSession === currentPubkey) return resolve();
      const waiter = {
        resolve: () => {
          clearTimeout(waiter.timer);
          resolve();
        },
        timer: setTimeout(() => {
          signerSessionWaiters = signerSessionWaiters.filter((w) => w !== waiter);
          reject(
            authState === 'loggedIn'
              ? new Error('nostr-bridge: the signer iframe did not get the session in time')
              : notLoggedInError()
          );
        }, SIGNER_SESSION_TIMEOUT_MS),
      };
      signerSessionWaiters.push(waiter);
    });
  }

  function dispatchEvolustr(method) {
    return (
      whenSignerHasSession()
        // The iframe can report its session before its "load" event fires, and
        // postToIframe refuses until then.
        .then(() => iframeLoaded)
        .then(() => dispatchRpc(method, []))
    );
  }

  function isSignerVault(ev) {
    if (!ev || ev.kind !== 30078 || !Array.isArray(ev.tags)) return false;
    const dTag = ev.tags.find((t) => Array.isArray(t) && t[0] === 'd');
    return !!dTag && typeof dTag[1] === 'string' && dTag[1].indexOf('evolustr:v1:signer:') === 0;
  }

  // ── Evolustr: signing the signer's own vault in passthrough mode ────────────
  // With an extension or bunker the signer iframe has no key, so it asks us to
  // sign its vault event (kind 30078, d "evolustr:v1:signer:…") with it. The
  // event content is encrypted for the signer; the iframe checks the signature.
  // Nothing else is signed this way.
  function signForSigner(data) {
    const requestId = data.requestId;
    const reply = (msg) => {
      const cw = iframeWindow();
      if (cw)
        cw.postMessage(
          Object.assign({ type: 'EVOLUSTR_SIGN_RESULT', requestId: requestId }, msg),
          config._bunkerMessageOrigin
        );
    };
    const ev = data.event;
    if (typeof requestId !== 'string' || !isSignerVault(ev)) {
      reply({ error: "Only the signer's own Evolustr vault can be signed this way" });
      return;
    }
    if (activeMode !== MODE_WNJ || !wnjNostr) {
      reply({ error: 'No extension or bunker is signing for this page' });
      return;
    }
    Promise.resolve()
      .then(() =>
        askWnj((nostr) =>
          nostr.signEvent({
            kind: ev.kind,
            created_at: ev.created_at,
            tags: ev.tags,
            content: ev.content,
          })
        )
      )
      .then(
        (signed) => {
          reply({ event: signed });
        },
        (err) => {
          reply({ error: (err && err.message) || 'Signing was refused' });
        }
      );
  }

  // ── NIP-46 RPC dispatcher ────────────────────────────────────────────────────
  // Evolustr methods may wait for the user to click inside the signer (a
  // passkey, a prompt), so they get no timeout.
  function dispatchRpc(method, params) {
    return new Promise((resolve, reject) => {
      if (authState === 'unknown') {
        // Queue: AUTH_STATE has not arrived yet
        pendingQueue.push({ method, params, resolve, reject });
        return;
      }
      if (authState === 'loggedOut') {
        reject(notLoggedInError());
        return;
      }

      // Collision-resistant ID: monotonic counter + random suffix
      const id = `req_${reqCounter++}_${Math.random().toString(36).slice(2, 8)}`;
      const timer =
        method.indexOf('evolustr_') === 0
          ? null
          : setTimeout(() => {
              delete pendingRequests[id];
              reject(
                new Error(
                  "nostr-bridge: RPC timeout for '" +
                    method +
                    "' after " +
                    RPC_TIMEOUT_MS / 1000 +
                    's without an answer from the signer'
                )
              );
            }, RPC_TIMEOUT_MS);

      pendingRequests[id] = { resolve, reject, timer };

      try {
        postToIframe({ id, method, params });
      } catch (err) {
        clearTimeout(timer);
        delete pendingRequests[id];
        reject(err);
      }
    });
  }

  // ── window.nostr Proxy ───────────────────────────────────────────────────────
  // Routing priority:
  //   1. MODE_WNJ  — user already connected via window.nostr.js; delegate everything there.
  //   2. iframe loggedIn — user authenticated via OAuth; use cached pubkey / iframe RPC.
  //   3. wnjNostr available, auth state not known yet — wait for it, then route
  //      again (#236): window.nostr.js isn't asked while the signer may still say
  //      "signed out", or its panel opens on a reload.
  //      Otherwise try window.nostr.js first (shows its widget); on success lock
  //      activeMode = MODE_WNJ. On failure (user cancelled or wnj not set up) fall
  //      through to the iframe.
  //   4. iframe queue — authState unknown (still loading) or loggedOut.
  function wnjGetPublicKey() {
    // No z-index manipulation needed here: WNJ's modal (9000) sits above the
    // iframe container (8999). Because we never hide anything on click, a
    // cancelled WNJ flow (promise that never resolves) leaves the iframe widget
    // fully visible and clickable.
    return askWnj((nostr) => nostr.getPublicKey()).then((pubkey) => {
      if (!pubkey) {
        // Some WNJ builds resolve with null/undefined on cancel.
        throw new Error('nostr-bridge: WNJ returned no pubkey (user cancelled)');
      }
      onSignerConnected(pubkey);
      return pubkey;
    });
  }

  // wnjNostr (window.nostr.js or an extension) returned a pubkey: route
  // signing to it, show the user's profile in the iframe widget, notify the page.
  function onSignerConnected(pubkey) {
    wnjConnectedPubkey = pubkey;
    saveWnjPubkey(pubkey);
    activeMode = MODE_WNJ;
    authState = 'loggedIn';
    currentPubkey = pubkey;
    sessionRestoreProtect = false;
    saveSession(pubkey, MODE_WNJ);
    const cw = iframeWindow();
    if (cw) {
      cw.postMessage({ type: 'WNJ_SESSION', pubkey: pubkey }, config._bunkerMessageOrigin);
    }
    if (wnjNostr === nativeNostrRef) watchNativeExtension();
    emitAuthState(true, pubkey);
  }

  const whenAuthKnown = () =>
    new Promise((resume) => {
      authKnownWaiters.push(resume);
    });

  function askSignerForPubkey() {
    return dispatchRpc('get_public_key', []).then((result) => {
      currentPubkey = result;
      return result;
    });
  }

  // Try window.nostr.js first; fall back to iframe on rejection.
  // Skip WNJ after an explicit logout so callers reach the iframe login.
  function connectForPubkey() {
    return wnjNostr && authState !== 'loggedOut'
      ? wnjGetPublicKey().catch(askSignerForPubkey)
      : askSignerForPubkey();
  }

  function buildNostrProxy() {
    const api = {
      getPublicKey() {
        if (activeMode === MODE_WNJ && wnjNostr) return askWnj((nostr) => nostr.getPublicKey());
        if (authState === 'loggedIn' && currentPubkey) return Promise.resolve(currentPubkey);
        // Before the signer has said whether anyone is signed in (a page
        // asking on load), wait for it (#236): asking window.nostr.js now
        // would open its panel on a reload while signed out.
        if (authState === 'unknown' && wnjNostr) {
          return whenAuthKnown().then(() =>
            authState === 'unknown' ? dispatchRpc('get_public_key', []) : api.getPublicKey()
          );
        }
        return connectForPubkey();
      },

      signEvent(event) {
        if (activeMode === MODE_WNJ && wnjNostr) return askWnj((nostr) => nostr.signEvent(event));
        return dispatchRpc('sign_event', [JSON.stringify(event)]).then((result) =>
          JSON.parse(result)
        );
      },

      nip04: {
        encrypt(recipientHex, plaintext) {
          if (activeMode === MODE_WNJ && wnjNostr && wnjNostr.nip04)
            return askWnj((nostr) => nostr.nip04.encrypt(recipientHex, plaintext));
          return dispatchRpc('nip04_encrypt', [recipientHex, plaintext]);
        },
        decrypt(senderHex, ciphertext) {
          if (activeMode === MODE_WNJ && wnjNostr && wnjNostr.nip04)
            return askWnj((nostr) => nostr.nip04.decrypt(senderHex, ciphertext));
          return dispatchRpc('nip04_decrypt', [senderHex, ciphertext]);
        },
      },

      nip44: {
        encrypt(recipientHex, plaintext) {
          if (activeMode === MODE_WNJ && wnjNostr && wnjNostr.nip44)
            return askWnj((nostr) => nostr.nip44.encrypt(recipientHex, plaintext));
          return dispatchRpc('nip44_encrypt', [recipientHex, plaintext]);
        },
        decrypt(senderHex, ciphertext) {
          if (activeMode === MODE_WNJ && wnjNostr && wnjNostr.nip44)
            return askWnj((nostr) => nostr.nip44.decrypt(senderHex, ciphertext));
          return dispatchRpc('nip44_decrypt', [senderHex, ciphertext]);
        },
      },

      // Evolustr Signer API: always answered by the signer iframe, also when an
      // extension or bunker signs (the iframe derives the keys; it asks the
      // extension or bunker only to sign its own vault event). The signer
      // identifies the app by this page's origin, never by anything sent here.
      evolustr: {
        capabilities() {
          return dispatchEvolustr('evolustr_capabilities');
        },
        getWrapKey() {
          return dispatchEvolustr('evolustr_get_wrap_key');
        },
        enrollPasskey() {
          return dispatchEvolustr('evolustr_enroll_passkey').then(() => {});
        },
      },
    };
    return api;
  }

  // ── window.nostr.js loader ────────────────────────────────────────────────────
  // Injects the CDN script, which installs itself as window.nostr.
  // We capture that implementation then reinstall our proxy on top.
  // Version is pinned and verified via SRI so a CDN compromise or silent upgrade
  // cannot execute arbitrary code in the parent page. This is the npm package's
  // own file (minified already), so its hash can be checked against npm; the
  // .min.js is made by jsDelivr and could change with its minifier (#326).
  const WNJ_SRC = 'https://cdn.jsdelivr.net/npm/window.nostr.js@0.8.1/dist/window.nostr.js';
  const WNJ_INTEGRITY = 'sha384-Y57qStiJBBagpUxIg2e2lrnj7aH1JVT6Y+drPz/fbzeki3vfDc4y2sZZyu/mYnxu';

  function loadWindowNostrJs() {
    return new Promise((resolve) => {
      var s = document.createElement('script');
      s.src = WNJ_SRC;
      s.dataset.startHidden = 'true'; // the widget is the single entry; WNJ opens programmatically
      s.dataset.accent = 'purple';
      s.integrity = WNJ_INTEGRITY;
      s.crossOrigin = 'anonymous'; // required for SRI checks on cross-origin scripts
      s.onload = resolve;
      s.onerror = resolve; // silently degrade if CDN is unavailable or hash mismatch
      document.head.appendChild(s);
    });
  }

  // WNJ's connect panel has no max-height: on a short phone screen it grows
  // past the top edge (bottom-anchored), hiding the bunker input and close
  // button with no way to scroll. Cap it to the viewport and let it scroll.
  // Once connected, WNJ also shows its own floating pill next to our avatar.
  // Our widget already shows the WNJ profile, so hide the pill (any closed-
  // state child) and keep only the open panel, which WNJ still raises for
  // the connect flow and bunker auth prompts.
  // Its own sign-ups ("Login with Google", "Generate identity", #326) are
  // hidden: beside the widget's Google they'd give the user a second, different
  // key, and a generated one stays in the page's storage without a backup.
  function injectWnjStyles() {
    // By what is in it, not by order: Next.js puts an element with a shadow
    // root of its own first in <body> (#331).
    const host = Array.prototype.find.call(
      document.body.children,
      (el) => el.shadowRoot && el.shadowRoot.getElementById('wnj')
    );
    const root = host && host.shadowRoot;
    if (!root || root.getElementById(WNJ_STYLE_ID)) return;
    const style = document.createElement('style');
    style.id = WNJ_STYLE_ID;
    style.textContent = [
      '.draggable > div {',
      '  max-height: calc(100vh - 16px);',
      '  max-height: calc(100dvh - 16px);',
      '  overflow-y: auto;',
      '  overscroll-behavior: contain;',
      '}',
      '.draggable > div:not(.animate-show) { display: none !important; }',
      '.animate-show > form + div:has(> button + span + button) { display: none !important; }',
    ].join('\n');
    root.appendChild(style);
  }

  // ── Native extension disconnect helper ──────────────────────────────────────
  function _nativeExtensionDisconnect() {
    if (activeMode !== MODE_WNJ) return;
    console.log('[bridge] _nativeExtensionDisconnect: probe failed → loggedOut');
    forgetExtensionCalls();
    activeMode = MODE_IFRAME;
    authState = 'loggedOut';
    currentPubkey = null;
    clearSession();
    applySize('button');
    var cwDisc = iframeWindow();
    if (cwDisc) cwDisc.postMessage({ type: 'WNJ_DISCONNECT' }, config._bunkerMessageOrigin);
    emitAuthState(false, null);
  }

  // Detect native extension disconnect (e.g. user locks/logs out of Alby).
  // On each tab focus, silently probe getPublicKey. If it fails or names another
  // account, send WNJ_DISCONNECT to the iframe. No answer doesn't sign the user
  // out: the widget says that the extension isn't answering (#327).
  function watchNativeExtension() {
    if (nativeWatchInstalled) return;
    nativeWatchInstalled = true;
    let probeInFlight = false;
    global.document.addEventListener('visibilitychange', () => {
      if (global.document.visibilityState !== 'visible') return;
      if (activeMode !== MODE_WNJ || probeInFlight) return;
      probeInFlight = true;
      const answered = (pk) => {
        probeInFlight = false;
        if (!pk || pk !== currentPubkey) _nativeExtensionDisconnect();
      };
      try {
        askWnj((nostr) => nostr.getPublicKey(), nativeNostrRef).then(answered, () => answered());
      } catch (_) {
        answered();
      }
    });
  }

  // ── Native extension probe ───────────────────────────────────────────────────
  // Probes the pre-existing window.nostr (if any) with a timeout.
  // If the extension is installed but locked/unresponsive it will time out and
  // we fall through to injecting the iframe bunker. An extension that is only
  // waiting for the user to approve its prompt answers later: onLate gets that
  // pubkey. `signedIn`: with the extension, before this load; then its silence
  // is worth telling (#327). Otherwise it may just wait for the user's approval.
  function probeNativeExtension(existingNostr, signedIn, onLate) {
    return new Promise((resolve) => {
      if (!existingNostr || typeof existingNostr.getPublicKey !== 'function') {
        resolve(null);
        return;
      }
      let timedOut = false;
      const timer = setTimeout(() => {
        timedOut = true;
        resolve(null);
      }, EXTENSION_TIMEOUT_MS);
      try {
        const asked = signedIn
          ? askWnj((nostr) => nostr.getPublicKey(), existingNostr)
          : existingNostr.getPublicKey();
        asked
          .then((pubkey) => {
            clearTimeout(timer);
            const pk = typeof pubkey === 'string' && pubkey.length > 0 ? pubkey : null;
            if (timedOut) {
              if (pk) onLate(pk);
              return;
            }
            // Return the pubkey so callers can dispatch AUTH_STATE without a
            // second getPublicKey() round-trip.
            resolve(pk);
          })
          .catch(() => {
            clearTimeout(timer);
            resolve(null);
          });
      } catch (_) {
        clearTimeout(timer);
        resolve(null);
      }
    });
  }

  // ── Public API ───────────────────────────────────────────────────────────────
  // Idempotent: React StrictMode, remounts and the data-client-id auto-init all
  // end up calling init() more than once; every call gets the first one's promise.
  function init(userConfig) {
    if (initPromise) {
      if (userConfig && (userConfig.clientId || '') !== (config.clientId || ''))
        console.warn(
          'nostr-bridge: already initialized ' +
            (config.clientId ? `with clientId ${config.clientId}` : 'without a clientId') +
            '; ignoring the new config.'
        );
      return initPromise;
    }
    initPromise = initOnce(userConfig).then(
      () => {
        resolveReady();
      },
      (err) => {
        // Bad config fails before anything is set up: let a corrected call retry.
        if (!initialized) initPromise = null;
        throw err;
      }
    );
    return initPromise;
  }

  // Options that don't go together, or no longer exist. Changes `userConfig`.
  function dropUnusableOptions(userConfig) {
    // Removed option: the signer's registry key is fixed when the signer is
    // built, so a page can't point it at a registry it controls (#59).
    if (userConfig.registrarUrl !== undefined) {
      console.warn(
        'nostr-bridge: registrarUrl was removed and is ignored; the signer uses the registry ' +
          'it was built with. Remove it from init().'
      );
      delete userConfig.registrarUrl;
    }
    // Without a clientId, the signer says in SIGNER_HELLO whether the page
    // gets its shared sign-in; the "no clientId" notice is logged then.
    if (!userConfig.nostrOnly) return;
    if (userConfig.clientId) {
      console.warn('nostr-bridge: nostrOnly turns Google/Apple/X sign-in off; ignoring clientId.');
      delete userConfig.clientId;
    }
    // forceIframe skips the extension and window.nostr.js, which are the
    // only sign-in left without Web3Auth.
    if (userConfig.forceIframe) {
      console.warn(
        'nostr-bridge: forceIframe needs Google/Apple/X sign-in; ignoring it with nostrOnly.'
      );
      userConfig.forceIframe = false;
    }
  }

  // Sanitize bunkerOrigin: keep origin + optional path, drop query/fragment.
  // This allows project-site hosting like /nostr-shard-signer on GitHub Pages.
  function sanitizeSignerAddress(given) {
    let url;
    try {
      url = new URL(given);
    } catch (_) {
      throw new Error(
        'nostr-bridge: bunkerOrigin must be an absolute URL like ' +
          DEFAULT_BUNKER_ORIGIN +
          ' (got ' +
          JSON.stringify(given) +
          '). Omit it to use the hosted signer.'
      );
    }
    return url.origin + (url.pathname === '/' ? '' : url.pathname.replace(/\/$/, ''));
  }

  function resolveConfig(userConfig) {
    dropUnusableOptions(userConfig);
    const siteSigner = sanitizeSignerAddress(userConfig.bunkerOrigin || DEFAULT_BUNKER_ORIGIN);
    let bunkerOrigin = siteSigner;

    // The user's own signer on this site (#72), unless the page is Nostr-only:
    // it signs in with the user's own Web3Auth project, so the site's clientId
    // and its account choice don't go to it.
    const ownSigner = userConfig.nostrOnly ? null : loadOwnSigner();
    if (ownSigner && ownSigner !== siteSigner) {
      console.info(`nostr-bridge: using the signer this user chose for this site: ${ownSigner}`);
      bunkerOrigin = ownSigner;
      delete userConfig.clientId;
      delete userConfig.globalLogin;
    }

    return Object.assign(
      { layout: 'floating', buttonSize: 'standard', forceIframe: false },
      userConfig,
      {
        bunkerOrigin: bunkerOrigin,
        // Browsers report event.origin as scheme+host+port only (no path).
        // Store the bare origin separately for postMessage origin validation.
        _bunkerMessageOrigin: new URL(bunkerOrigin).origin,
        _ownSigner: bunkerOrigin !== siteSigner,
      }
    );
  }

  // Light or dark (#168): validated; the system setting unless the page chose.
  function setUpTheme() {
    if (config.theme !== undefined && THEMES.indexOf(config.theme) === -1) {
      console.warn('nostr-bridge: theme must be "auto", "light" or "dark"; using "auto"');
      delete config.theme;
    }
    if (pendingTheme && config.theme === undefined) config.theme = pendingTheme;
    if (darkQuery && typeof darkQuery.addEventListener === 'function')
      darkQuery.addEventListener('change', () => {
        if (config.theme !== 'light' && config.theme !== 'dark') applyTheme();
      });
  }

  // Called BEFORE any async work: the iframe sends AUTH_STATE:false (which calls
  // clearSession()) while WNJ is still loading from the CDN. Reading the session
  // early and setting sessionRestoreProtect immediately prevents the iframe's
  // bootstrap false from wiping the saved WNJ session before we can use it.
  function readSavedSession() {
    const savedSession = loadSession();
    // A Web3Auth session can't be restored on a Nostr-only page. Without a
    // clientId it may come back through the shared project; SIGNER_HELLO
    // ends the wait if the signer has none.
    if (savedSession && savedSession.mode !== MODE_WNJ && config.nostrOnly) {
      clearSession();
      return null;
    }
    console.log('[bridge] savedSession:', savedSession);
    if (savedSession) {
      authState = 'loggedIn';
      currentPubkey = savedSession.pubkey;
      // Use MODE_IFRAME as a placeholder until wnjNostr is determined
      // (finishSessionRestore). sessionRestoreProtect blocks the iframe's
      // AUTH_STATE:false (and its clearSession() call) for both IFRAME and WNJ
      // saved sessions.
      activeMode = MODE_IFRAME;
      sessionRestoreProtect = true;
    }
    return savedSession;
  }

  /** The extension's window.nostr, or null: none, or the user left it out (#327). */
  function findExtension(savedSession) {
    const found = typeof global.nostr !== 'undefined' ? global.nostr : null;
    if (!found || !skipsExtension(savedSession)) return found;
    try {
      // Out of the way, so window.nostr.js installs itself.
      Object.defineProperty(global, 'nostr', {
        value: undefined,
        writable: true,
        configurable: true,
      });
    } catch (_) {
      return found; // locked by the extension: it can't be left out
    }
    console.info('nostr-bridge: leaving the extension out; the user chose another sign-in here.');
    return null;
  }

  async function connectExtension(nativeNostr, savedSession) {
    nativeNostrRef = nativeNostr;
    const signedIn = !!savedSession && savedSession.mode === MODE_WNJ;
    const nativePubkey = await probeNativeExtension(nativeNostr, signedIn, (latePubkey) => {
      // The user approved the extension's prompt after the timeout. Don't
      // replace a login that happened in the meantime.
      if (authState === 'loggedIn') return;
      console.info('nostr-bridge: extension answered late; signing in with it.');
      onSignerConnected(latePubkey);
      flushQueue();
    });
    // The extension is the Nostr signer on offer either way: window.nostr.js
    // refuses to install next to it. If it didn't answer (locked, or waiting
    // for the user to approve), the sign-in chooser offers it, and picking
    // that asks the extension again.
    wnjNostr = nativeNostr;
    if (nativePubkey) {
      console.info(
        'nostr-bridge: native extension active; delegating signing to it, showing profile in iframe.'
      );
      // The iframe receives WNJ_SESSION when it boots and sends its
      // AUTH_STATE:false message.
      onSignerConnected(nativePubkey);
      flushQueue();
    } else {
      console.info(
        'nostr-bridge: extension did not answer within ' +
          EXTENSION_TIMEOUT_MS / 1000 +
          's; offering it in the sign-in chooser.'
      );
    }
  }

  // Load window.nostr.js — gives users a UI to connect Alby, Amber,
  // or any NIP-46 bunker via the floating widget.
  // window.nostr must be absent (or already WNJ) when the script runs;
  // if it finds a foreign object there it calls destroyWnj() and exits.
  async function connectWindowNostrJs(savedSession) {
    await loadWindowNostrJs();
    // Detect WNJ by the isWnj sentinel it stamps on its own implementation.
    const afterLoad = typeof global.nostr !== 'undefined' ? global.nostr : null;
    wnjNostr = afterLoad !== null && afterLoad.isWnj === true ? afterLoad : null;
    if (!wnjNostr) return;

    injectWnjStyles();
    if (!savedSession) reconnectWnjBunker();
    watchWnjPointer();
  }

  // ── window.nostr.js's bunker connection ──────────────────────────────────────
  const WNJ_POINTER_KEY = 'wnj:bunkerPointer';
  let wnjDisconnectTimer = null;
  // Saved when wnjDoDisconnect fires so a late setItem can recover the session.
  let wnjLastKnownPubkey = null;

  function readWnjPointer() {
    try {
      return localStorage.getItem(WNJ_POINTER_KEY);
    } catch (_) {
      return null;
    }
  }

  // A real bunker connection is non-trivial JSON. Empty or null means either truly
  // disconnected or that WNJ wrote a cleanup/empty value on logout.
  const isRealPointer = (pointer) => !!pointer && pointer.length > 2;

  // Auto-reconnect: if WNJ has a live bunker pointer but no bridge session
  // (e.g. the user previously clicked Disconnect in the profile modal,
  // which clears the bridge session without disconnecting the WNJ bunker),
  // call wnjGetPublicKey() silently — WNJ will resolve immediately since
  // it is already connected, and the iframe will receive WNJ_SESSION.
  function reconnectWnjBunker() {
    if (!isRealPointer(readWnjPointer())) return;
    console.log('[bridge] WNJ bunker pointer found with no saved session — auto-reconnecting');
    try {
      wnjGetPublicKey().catch(() => {
        /* ignore */
      });
    } catch (_) {}
  }

  function wnjDoDisconnect() {
    wnjDisconnectTimer = null;
    // Before treating this as a genuine disconnect, check whether WNJ has
    // already re-added the bunker pointer.  NIP-46 reconnects can take several
    // seconds (WebSocket + handshake); if the key is back, abort.
    const pointer = readWnjPointer();
    const hasRealPointer = isRealPointer(pointer);
    console.log(
      '[bridge] wnjDoDisconnect: pointer=%s hasReal=%s activeMode=%s',
      pointer,
      hasRealPointer,
      activeMode
    );
    if (hasRealPointer) {
      console.log('[bridge] wnjDoDisconnect: valid pointer → reconnect detected, abort');
      return; // WNJ reconnected — not a real disconnect
    }
    if (activeMode !== MODE_WNJ) return; // already handled elsewhere
    console.log('[bridge] wnjDoDisconnect: genuine disconnect → loggedOut');
    wnjLastKnownPubkey = currentPubkey; // remember for late-reconnect recovery
    if (containerEl) containerEl.style.display = '';
    logoutWnj(); // also tells the iframe to exit WNJ profile mode
  }

  function onWnjPointerSet(value) {
    console.log(
      '[bridge] setItem wnj:bunkerPointer: timer=%s activeMode=%s lastPubkey=%s',
      wnjDisconnectTimer,
      activeMode,
      wnjLastKnownPubkey
    );
    if (wnjDisconnectTimer === null) {
      if (activeMode !== MODE_WNJ && wnjLastKnownPubkey) recoverWnjSession();
      return;
    }
    // Only treat as a reconnect if the new value looks like a real bunker
    // connection. WNJ may write an empty/cleanup string during logout;
    // cancelling on that would swallow the disconnect.
    if (isRealPointer(value)) {
      console.log('[bridge] setItem: valid value → cancel pending disconnect (reconnect)');
      clearTimeout(wnjDisconnectTimer);
      wnjDisconnectTimer = null;
    } else {
      console.log('[bridge] setItem: empty/short value → keep timer (logout cleanup write)');
    }
  }

  // The grace-period timer already fired before WNJ finished reconnecting.
  // WNJ is now connected — recover the session with the last known pubkey.
  function recoverWnjSession() {
    console.log('[bridge] setItem: late reconnect recovery, pubkey=%s', wnjLastKnownPubkey);
    const pubkey = wnjLastKnownPubkey;
    wnjLastKnownPubkey = null;
    wnjConnectedPubkey = pubkey;
    saveWnjPubkey(pubkey);
    activeMode = MODE_WNJ;
    authState = 'loggedIn';
    currentPubkey = pubkey;
    saveSession(pubkey, MODE_WNJ);
    const cw = iframeWindow();
    if (cw) cw.postMessage({ type: 'WNJ_SESSION', pubkey: pubkey }, config._bunkerMessageOrigin);
    emitAuthState(true, pubkey);
  }

  function onWnjPointerRemoved() {
    console.log('[bridge] removeItem wnj:bunkerPointer: activeMode=%s', activeMode);
    if (activeMode !== MODE_WNJ) return;
    // Clear the bridge session NOW — before any async timer — so that if
    // the page is reloaded within the grace window the session is already
    // gone and the user won't be auto-reconnected.
    clearSession();
    // Cancel any existing timer (debounce rapid remove/re-add cycles).
    if (wnjDisconnectTimer !== null) clearTimeout(wnjDisconnectTimer);
    // 300 ms is enough time for WNJ to re-add the pointer if this is a
    // reconnect (WNJ reconnect fires setItem without removeItem, but we
    // keep a tiny window for edge cases).  300 ms also means logout UI
    // is nearly instant rather than the old 3–10 s delay.
    console.log('[bridge] removeItem: session cleared; firing disconnect in 300ms');
    wnjDisconnectTimer = setTimeout(wnjDoDisconnect, 300);
  }

  // Detect WNJ disconnect: WNJ calls
  // localStorage.removeItem("wnj:bunkerPointer") when the user disconnects,
  // but ALSO calls removeItem then setItem during page-load reconnection
  // (e.g. restoring a saved NIP-46 bunker session on reload).
  //
  // Strategy: intercept both setItem and removeItem.
  //  • removeItem("wnj:bunkerPointer") → start a short countdown
  //  • setItem("wnj:bunkerPointer", …) → cancel the countdown (WNJ reconnected)
  //  • After it with no re-add → genuine disconnect → reset to iframe mode
  //
  // The hooks go on Storage.prototype: Firefox and Safari store an assigned
  // localStorage.setItem as an item named "setItem" and never call it (#239).
  let wnjPointerWatched = false;
  function watchWnjPointer() {
    if (wnjPointerWatched) return;
    wnjPointerWatched = true;
    const storage = global.Storage && global.Storage.prototype;
    let local = null;
    try {
      local = localStorage; // throws where the page's storage is blocked
    } catch (_) {}
    if (!storage || !local) return;
    forgetOldHooks();
    const origSetItem = storage.setItem;
    storage.setItem = function (key, value) {
      origSetItem.call(this, key, value);
      if (this === local && key === WNJ_POINTER_KEY) onWnjPointerSet(value);
    };
    const origRemoveItem = storage.removeItem;
    storage.removeItem = function (key) {
      origRemoveItem.call(this, key); // always perform the actual removal immediately
      if (this === local && key === WNJ_POINTER_KEY) onWnjPointerRemoved();
    };
  }

  // Older bridges left their hooks as items in Firefox and Safari (#239).
  function forgetOldHooks() {
    try {
      ['setItem', 'removeItem'].forEach((name) => {
        const item = localStorage.getItem(name);
        if (item && item.indexOf('WNJ_POINTER_KEY') !== -1) localStorage.removeItem(name);
      });
    } catch (_) {}
  }

  // Reinstall our proxy on top (locks window.nostr so nothing else overwrites it).
  function installNostrProxy() {
    const proxy = buildNostrProxy();
    try {
      Object.defineProperty(global, 'nostr', {
        get() {
          return proxy;
        },
        set() {
          /* ignore */
        },
        configurable: true,
      });
    } catch (_) {
      global.nostr = proxy;
    }
  }

  function restoreBackgroundWnj() {
    if (!wnjNostr) return;
    const savedWnj = loadWnjPubkey();
    if (!savedWnj) return;
    if (wnjNostr === nativeNostrRef || isRealPointer(readWnjPointer())) {
      wnjConnectedPubkey = savedWnj;
    } else {
      saveWnjPubkey(null);
    }
  }

  // Finalize the saved session's restore now that wnjNostr is known.
  function finishSessionRestore(savedSession) {
    // Determine the real mode — wnjNostr is now set (or null if unavailable).
    activeMode = savedSession.mode === MODE_WNJ && wnjNostr ? MODE_WNJ : MODE_IFRAME;
    console.log(
      '[bridge] finalize: savedMode=%s wnjNostr=%s → activeMode=%s',
      savedSession.mode,
      !!wnjNostr,
      activeMode
    );

    if (activeMode === MODE_WNJ) {
      // WNJ is handling signing — iframe shows the WNJ user's profile.
      // WNJ_SESSION is sent when the iframe's AUTH_STATE:false or restored AUTH_SUCCESS arrives.
      wnjConnectedPubkey = savedSession.pubkey;
      saveWnjPubkey(savedSession.pubkey);
      sessionRestoreProtect = false; // no AUTH_SUCCESS expected from iframe
      console.log('[bridge] WNJ mode: wnj:bunkerPointer in storage =', readWnjPointer());
    } else {
      // If an external signer was also connected alongside Web3Auth (#307),
      // remember it so the iframe switcher still shows it after reload.
      restoreBackgroundWnj();
      // IFRAME mode: keep sessionRestoreProtect to block the iframe's initial
      // AUTH_STATE:false while Web3Auth restores its own session in the background.
      // Safety net: if AUTH_SUCCESS never arrives (session truly expired),
      // expire the protection and notify the portal as disconnected.
      setTimeout(endSessionRestore, IFRAME_AUTH_STATE_TIMEOUT_MS);
    }

    // Notify the portal so it shows the connected state on reload.
    emitAuthState(true, savedSession.pubkey);
    flushQueue();
  }

  // The user's own signer didn't answer (#72): forget it and reload with the
  // site's signer, or the widget would stay broken on this site.
  function checkOwnSignerAnswers() {
    setTimeout(() => {
      if (signerHello) return;
      console.warn(
        'nostr-bridge: the signer this user chose (' +
          config.bunkerOrigin +
          ") didn't answer; " +
          "going back to the site's signer."
      );
      forgetOwnSigner();
    }, OWN_SIGNER_HELLO_MS);
  }

  async function initOnce(userConfig) {
    config = resolveConfig(Object.assign({}, userConfig));
    initialized = true;
    setUpTheme();
    const savedSession = readSavedSession();

    // Save a reference to any pre-existing window.nostr (native extension).
    // Do NOT install our proxy yet — window.nostr.js will refuse to set up
    // if it finds a non-WNJ object already occupying window.nostr.
    const nativeNostr = findExtension(savedSession);

    // Register message listener before the iframe loads
    global.addEventListener('message', onMessage);

    if (!config.forceIframe) {
      if (nativeNostr) await connectExtension(nativeNostr, savedSession);
      else await connectWindowNostrJs(savedSession);
    }

    installNostrProxy();
    if (savedSession) finishSessionRestore(savedSession);

    // AUTH_STATE timeout: if the iframe doesn't report back in time,
    // flush the pending queue as logged-out to unblock callers.
    authStateTimer = setTimeout(() => {
      if (authState === 'unknown') {
        authState = 'loggedOut';
        flushQueue();
        emitAuthState(false, null);
      }
    }, IFRAME_AUTH_STATE_TIMEOUT_MS);

    // Inject iframe (deferred if DOM not ready yet)
    if (document.body) {
      injectIframe();
    } else {
      document.addEventListener('DOMContentLoaded', injectIframe);
    }
    if (config._ownSigner) checkOwnSignerAnswers();
  }

  // Waits until the signer listens: its frame's "load" fires earlier, and a
  // message sent then is lost. Goes on after a while if it never answers.
  async function signerListens() {
    await iframeLoaded;
    await Promise.race([
      iframeAnswered,
      new Promise((resolve) => {
        setTimeout(resolve, IFRAME_AUTH_STATE_TIMEOUT_MS);
      }),
    ]);
  }

  // Opens the signer's sign-in modal, the same one the widget's "Sign in"
  // button opens (it also offers window.nostr.js / the extension when present).
  // Resolves once the modal was requested; onAuthChange reports the outcome.
  async function login() {
    if (!initPromise) throw new Error('nostr-bridge: call NostrBridge.init() before login()');
    await readyPromise;
    if (authState === 'loggedIn') return;
    await signerListens();
    if (authState === 'loggedIn') return; // restored meanwhile
    postToIframe({ type: 'OPEN_LOGIN' });
  }

  // Opens the widget's profile panel, as a click on the avatar does (#221): the
  // way back from the page's own settings. Signed out, the same as login().
  // The signer ignores it while it asks something or a sign-in is under way.
  async function openPanel() {
    if (!initPromise) throw new Error('nostr-bridge: call NostrBridge.init() before openPanel()');
    await readyPromise;
    if (authState !== 'loggedIn') return login();
    await signerListens();
    postToIframe({ type: 'OPEN_PANEL' });
  }

  // Signs the user out (Web3Auth session, or the window.nostr.js / extension
  // routing). Resolves once the bridge reports the logged-out state.
  async function logout() {
    if (!initPromise) return;
    await readyPromise;
    if (authState !== 'loggedIn') return;
    if (activeMode === MODE_WNJ) {
      // Also clear any cached Web3Auth accounts in the iframe (#307).
      const cw = iframeWindow();
      if (cw) cw.postMessage({ type: 'LOGOUT' }, config._bunkerMessageOrigin);
      logoutWnj();
      return;
    }
    // A pending session restore would swallow the iframe's AUTH_STATE:false.
    sessionRestoreProtect = false;
    // After a reload the bridge restores its saved session at once, before the
    // iframe has restored its own: a LOGOUT sent then was lost, and the site
    // stayed signed in (#121). Wait for the iframe's own state first.
    await signerListens();
    await new Promise((resolve) => {
      var done = false;
      var unsubscribe = () => {};
      var finish = () => {
        if (done) return;
        done = true;
        clearTimeout(timer);
        unsubscribe();
        resolve();
      };
      var timer = setTimeout(() => {
        // The signer did not answer: drop the bridge's session anyway.
        if (authState === 'loggedIn') {
          authState = 'loggedOut';
          currentPubkey = null;
          clearSession();
          applySize('button');
          emitAuthState(false, null);
        }
        finish();
      }, IFRAME_AUTH_STATE_TIMEOUT_MS);
      unsubscribe = onAuthChange((s) => {
        if (!s.loggedIn) finish();
      });
      postToIframe({ type: 'LOGOUT' });
    });
  }

  // <script src=".../nostr-bridge.js" data-client-id="…"> (or any other data-*
  // option) initializes itself; an explicit init() afterwards gets the same promise.
  function autoInit() {
    var ds = currentScript && currentScript.dataset;
    var keys = [
      'clientId',
      'bunkerOrigin',
      'layout',
      'buttonSize',
      'mountSelector',
      'locale',
      'globalLogin',
      'signInUi',
      'theme',
      'permissions',
    ];
    var flags = ['forceIframe', 'poweredBy', 'nostrOnly', 'appSettings'];
    if (!ds || !keys.concat(flags).some((key) => ds[key] !== undefined)) return;
    var cfg = {};
    keys.forEach((key) => {
      if (ds[key]) cfg[key] = ds[key];
    });
    flags.forEach((key) => {
      if (ds[key] !== undefined) cfg[key] = ds[key] !== 'false';
    });
    init(cfg).catch((err) => {
      console.error(err);
    });
  }

  // ── Expose ───────────────────────────────────────────────────────────────────
  global.NostrBridge = {
    apiVersion: API_VERSION,
    init,
    // Resolves once init() has completed (window.nostr installed, widget injected).
    ready: readyPromise,
    onAuthChange,
    login,
    logout,
    openPanel,
    setTheme,
    // Returns the current auth state synchronously.  Portals can call this
    // after awaiting init() as a fallback when the session-restore dispatch
    // fires before their message listener is attached.
    getAuthState() {
      return { loggedIn: authState === 'loggedIn', pubkey: currentPubkey };
    },
    // Returns the saved session from localStorage synchronously — callable before
    // init() resolves so portals can pre-render the connected state immediately.
    getSavedSession: loadSession,
  };

  autoInit();
})(window);
