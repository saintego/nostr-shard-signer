/**
 * Type declarations for nostr-bridge.js
 * https://signer.shardsigner.com/nostr-bridge.js
 *
 * nostr-bridge.js is a classic script (not an ES module): load it with a
 * <script> tag, or with loadNostrBridge() from the nostr-shard-signer npm
 * package, which also ships these types. Without npm, copy this file into
 * your project, or reference it:
 *
 *   /// <reference path="./nostr-bridge.d.ts" />
 *
 * The interfaces are global, and can also be imported by name:
 *
 *   import type { NostrBridgeConfig, NostrBridgeAuthState } from "./nostr-bridge";
 *
 * This file does not type `window.nostr`, so it coexists with other NIP-07
 * declarations. To type `window.nostr` as the bridge's signer, also include
 * nostr-bridge-window.d.ts.
 *
 * Docs for AI coding agents: https://saintego.github.io/nostr-shard-signer/llms.txt
 */

export type NostrUnsignedEvent = globalThis.NostrUnsignedEvent;
export type NostrSignedEvent = globalThis.NostrSignedEvent;
export type NostrBridgeSigner = globalThis.NostrBridgeSigner;
export type NostrBridgeConfig = globalThis.NostrBridgeConfig;
export type NostrBridgeAuthState = globalThis.NostrBridgeAuthState;
export type NostrBridgeSavedSession = globalThis.NostrBridgeSavedSession;
export type NostrBridgeApi = globalThis.NostrBridgeApi;
export type NostrBridgeEvent = globalThis.NostrBridgeEvent;
export type NostrBridgeEvolustr = globalThis.NostrBridgeEvolustr;
export type NostrBridgeEvolustrCapabilities = globalThis.NostrBridgeEvolustrCapabilities;

declare global {
  /** Unsigned Nostr event (NIP-01) as passed to `window.nostr.signEvent`. */
  interface NostrUnsignedEvent {
    kind: number;
    created_at: number;
    tags: string[][];
    content: string;
    /** Ignored; the signer always uses the logged-in user's pubkey. */
    pubkey?: string;
  }

  /** Signed Nostr event returned by `window.nostr.signEvent`. */
  interface NostrSignedEvent extends NostrUnsignedEvent {
    id: string;
    pubkey: string;
    sig: string;
  }

  /**
   * Standard NIP-07 signer, installed on `window.nostr` by `NostrBridge.init()`.
   *
   * Calls made before the signer iframe has reported its auth state are queued.
   * If the user is not logged in, calls reject with an Error whose message starts
   * with "nostr-bridge: user is not logged in". Don't rely on these calls to
   * prompt a login: the user signs in with the bridge widget's "Sign in" button,
   * or your own button calling `NostrBridge.login()`. Use
   * `NostrBridge.onAuthChange` to know when that happens.
   */
  interface NostrBridgeSigner {
    /** Returns the user's public key as 64-char lowercase hex (not npub). */
    getPublicKey(): Promise<string>;
    /**
     * Signs an event. With Web3Auth login, the signer asks once per permission
     * group and site (posting, lists, chats, sync, profile, uploads, logins…):
     * Allow, Ask each time or Deny. Posting is allowed by default; a denied group
     * rejects with `Refused: not allowed on this site` (extensions and bunkers
     * apply their own rules). Rejects
     * after 30 s without an answer from the signer; a call waiting on the user's
     * confirmation waits until they answer.
     */
    signEvent(event: NostrUnsignedEvent): Promise<NostrSignedEvent>;
    /** NIP-04 encryption (legacy DMs). Both methods show a confirmation prompt with Web3Auth login. */
    nip04: {
      encrypt(recipientPubkeyHex: string, plaintext: string): Promise<string>;
      decrypt(senderPubkeyHex: string, ciphertext: string): Promise<string>;
    };
    /** NIP-44 encryption. Decrypt shows a confirmation prompt with Web3Auth login. */
    nip44: {
      encrypt(recipientPubkeyHex: string, plaintext: string): Promise<string>;
      decrypt(senderPubkeyHex: string, ciphertext: string): Promise<string>;
    };
    /**
     * Evolustr Signer API (https://github.com/saintego/evolustr, SPEC §5.4): a
     * key per app for its encrypted data, derived in the signer from this
     * page's origin. Works with Web3Auth login and with an extension or bunker.
     * Calls may wait for the user to click inside the signer (a prompt, a
     * passkey), so they have no timeout; don't add a short one.
     */
    evolustr: NostrBridgeEvolustr;
  }

  /** What the signer offers this page (Evolustr SPEC §5.4). */
  interface NostrBridgeEvolustrCapabilities {
    identity: "verified" | "connection";
    /** The app id the signer derives the key for: this page's origin, or `nsite:<npub>`. */
    appId: string;
    /** Labels this signer's wraps in app vaults; null until its key is unlocked. */
    signerId: string | null;
    /** The signer's master key is unlocked. */
    ready: boolean;
    /** The master key can be unlocked with a signer passkey. */
    signerPasskey: boolean;
    /** The master key survives losing this device. */
    recoverable: boolean;
    /** Anyone with the user's nsec can derive the app keys. */
    nsecProtected: boolean;
  }

  interface NostrBridgeEvolustr {
    capabilities(): Promise<NostrBridgeEvolustrCapabilities>;
    /** 32-byte key for this page's app vault, base64url. Asks the user the first time. */
    getWrapKey(): Promise<string>;
    /** Adds a signer passkey; the signer shows its own UI. */
    enrollPasskey(): Promise<void>;
  }

  interface NostrBridgeConfig {
    /**
     * Your Web3Auth client ID. Optional. With it, Google/Apple/X sign-in works
     * on origins registered for it in the portal or listed in the project's
     * Allowlist URLs in the Web3Auth dashboard (which must also list
     * https://signer.shardsigner.com), and users get keys of your project.
     *
     * Without it, Google/Apple/X sign-in goes through the hosted signer's
     * shared project: no setup, and a user gets the same npub on every site
     * that uses it. Shared sign-in is free while donations cover it and may be
     * limited or become paid; moving a live site to its own clientId later
     * gives its users new npubs. Users can always also sign in with a NIP-07
     * extension or a NIP-46 bunker.
     */
    clientId?: string;
    /**
     * Turn Google/Apple/X sign-in off: users sign in with a NIP-07 extension
     * or a NIP-46 bunker only, and `clientId` is ignored. Default false.
     */
    nostrOnly?: boolean;
    /**
     * With your own `clientId`: whether users may use their global account
     * (the same identities on every site; the signer's operator can open it,
     * you can't) next to an account only for your site. "offer" (default):
     * Sign up asks; "off": accounts only for your site; "require": the global
     * account only.
     */
    globalLogin?: "offer" | "off" | "require";
    /**
     * Base URL where signer.html is hosted. Defaults to the hosted signer,
     * "https://signer.shardsigner.com". Only set it when you
     * self-host the signer. A user who chose their own signer in the widget
     * ("Use my own signer") gets that one instead, without your clientId.
     */
    bunkerOrigin?: string;
    /**
     * Skip the installed NIP-07 extension (Alby, nos2x…) and window.nostr.js,
     * and always use the Web3Auth iframe. Default false. Ignored with `nostrOnly`.
     */
    forceIframe?: boolean;
    /**
     * "floating" (default): fixed widget in the bottom-right corner.
     * "in-place": widget rendered inside `mountSelector`.
     */
    layout?: "floating" | "in-place";
    /** Default "standard". */
    buttonSize?: "standard" | "large_social_grid";
    /** CSS selector of the element to render into when layout is "in-place". Falls back to <body>. */
    mountSelector?: string;
    /** Show the "Powered by nostr-shard-signer" link on the sign-in sheet. Default true. */
    poweredBy?: boolean;
    /**
     * The widget's language as a language code ("es", "pt-BR"). Used only if the
     * signer has text in that language; otherwise the browser's language, then
     * English. Pages can't supply the signer's text.
     */
    locale?: string;
    /**
     * Shared sign-in: "panel" (default) shows Web3Auth's own panel in the
     * widget, with every provider the project offers, in Web3Auth's languages;
     * "buttons" signs in in the signer's window with its own Google, Apple,
     * Facebook and X buttons, in the signer's languages. Pages can't supply
     * the signer's text.
     */
    signInUi?: "panel" | "buttons";
    /**
     * The widget light or dark: "auto" (default) follows the system setting,
     * "light" and "dark" are the page's choice. Change it later with
     * NostrBridge.setTheme(). Pages can't pass colours.
     */
    theme?: "auto" | "light" | "dark";
    /**
     * The permission groups the app needs (#286): "posting", "lists", "chats",
     * "marmot", "sync", "profile", "uploads", or NIP-46 permissions such as
     * "sign_event:13" and "nip44_decrypt", mapped to their groups. With the
     * first group question on a site, the signer asks the ones still unset on
     * the same screen, so a restore asks once. Every group can be unticked; the
     * signer words the question. Unknown entries are ignored, at most 20 are
     * read. Only the signer's OAuth login uses it: extensions and bunkers keep
     * their own rules.
     */
    permissions?: readonly string[] | string;
    /**
     * Show "More" next to the tabs of the widget's profile panel (#221), for
     * signed-in users. Clicking it closes the widget and fires
     * "nostr-bridge:app-settings" on `window`; the page then shows its own
     * settings. The signer never shows the page's settings or text. Default false.
     */
    appSettings?: boolean;
  }

  interface NostrBridgeAuthState {
    loggedIn: boolean;
    /** Hex pubkey, or null when logged out. */
    pubkey: string | null;
  }

  interface NostrBridgeSavedSession {
    pubkey: string;
    /** "iframe" = Web3Auth login, "wnj" = NIP-07 extension or NIP-46 bunker. */
    mode: "iframe" | "wnj";
  }

  interface NostrBridgeApi {
    /**
     * Version of this API, bumped on breaking changes. The npm package's
     * loader checks it against the version its types describe.
     */
    readonly apiVersion: number;
    /**
     * Installs `window.nostr` and injects the signer widget. Safe to call more
     * than once (React StrictMode, remounts, after data-client-id auto-init):
     * later calls return the first call's promise and ignore their config.
     * Rejects if bunkerOrigin is not a valid URL; a corrected call may then retry. Await it before reading `window.nostr`.
     */
    init(config?: NostrBridgeConfig): Promise<void>;
    /** Resolves once init() has completed, however it was called. */
    readonly ready: Promise<void>;
    /**
     * Calls `callback` on every login/logout, and when the user switches to
     * another identity on this site (same `loggedIn`, new `pubkey`). If the auth state is already known,
     * it is also called right away with the current state, so a session restored
     * before subscribing is not missed. Returns an unsubscribe function.
     * Same data as the "nostr-bridge:auth" window event.
     */
    onAuthChange(callback: (state: NostrBridgeAuthState) => void): () => void;
    /**
     * Opens the signer's sign-in modal, like the widget's "Sign in" button, so
     * apps can use their own login button. Resolves once the modal was requested
     * (immediately if already logged in); `onAuthChange` reports the outcome.
     * Rejects if init() was never called.
     */
    login(): Promise<void>;
    /**
     * Opens the widget's profile panel at its first tab, as a click on the
     * avatar does (#221), e.g. to lead back from your app's settings. Signed
     * out, it does the same as `login()`. Ignored while the signer asks the
     * user something or has a window open. Close your own panel first if it's in
     * the widget's place. Resolves once the panel was requested; its buttons
     * react about a second after it opens. Rejects if init() was never called.
     */
    openPanel(): Promise<void>;
    /** Signs the user out. Resolves once the logged-out state is reported. */
    logout(): Promise<void>;
    /**
     * The widget's theme from now on ("auto", "light" or "dark"), e.g. when the
     * page's own dark-mode toggle changes. Throws on any other value.
     */
    setTheme(theme: "auto" | "light" | "dark"): void;
    /** Current auth state, synchronously. */
    getAuthState(): NostrBridgeAuthState;
    /** Session cached in localStorage from a previous visit, callable before init(). */
    getSavedSession(): NostrBridgeSavedSession | null;
  }

  /**
   * Legacy form of the auth/error notifications; prefer `NostrBridge.onAuthChange`
   * or the "nostr-bridge:auth" event for auth changes.
   * Events the bridge dispatches on `window` as MessageEvents with
   * `event.origin === ""` (no real sender). Check the origin so other
   * postMessage traffic can't fake them:
   *
   *   window.addEventListener("message", (e) => {
   *     if (e.origin !== "" || e.data?.type !== "AUTH_STATE") return;
   *     ...
   *   });
   */
  type NostrBridgeEvent =
    | { type: "AUTH_STATE"; loggedIn: boolean; pubkey: string | null }
    | {
        type: "SIGNER_ERROR";
        /**
         * CLIENT_ID_NOT_FOUND | DOMAIN_NOT_REGISTERED |
         * WEB3AUTH_INIT_FAILED | MISSING_ROOT_PUBKEY | NO_SIGN_IN_METHOD | NESTED_FRAME |
         * NOT_EMBEDDED | PROTOCOL_UNSUPPORTED | INIT_ERROR | LOGIN_FAILED |
         * KEY_EXPORT_OFF | SHARED_SIGN_IN_PAUSED
         */
        code: string;
        message: string;
        /** How to fix it; empty for codes without a known fix. */
        hint: string;
      };

  interface WindowEventMap {
    /** Fired on `window` when the user logs in or out. */
    "nostr-bridge:auth": CustomEvent<NostrBridgeAuthState>;
    /**
     * Fired on `window` when the user clicks "More" in the widget
     * (`appSettings: true`). `detail`: where the open widget was, in viewport
     * pixels, so the page's panel can take its place.
     */
    "nostr-bridge:app-settings": CustomEvent<DOMRect>;
  }

  var NostrBridge: NostrBridgeApi;
}
