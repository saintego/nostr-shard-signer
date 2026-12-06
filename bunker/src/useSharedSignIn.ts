// The widget's side of the global account (#80, #83), as a hook so App.tsx
// doesn't grow (AGENTS.md, Files): restore this site's identity from its cache,
// the sign-in sheet, and the global popup opened from the user's click in it.
// On sites with their own clientId, useSiteAccount points it at the site
// login's cache slot and marker address (`target`).
import { createElement, useCallback, useEffect, useRef, useState } from 'react';
import { IdentitySwitcher } from './components/IdentitySwitcher';
import { SharedSignInSheet } from './components/SharedSignInSheet';
import { recordBackup } from './lib/backup';
import { keyMaterialFromSecret } from './lib/identity';
import type { Provider } from './lib/popupLogin';
import { setupErrorMessages } from './lib/setupErrorMessages';
import {
  restoreSharedSession,
  type SharedSession,
  signInFailure,
  signInGlobally,
  switchSharedIdentity,
} from './lib/sharedSignIn';
import { type CacheSlot, SHARED_SLOT } from './lib/siteCache';
import { useMessages } from './lib/useMessages';
import type { KeyMaterial } from './lib/web3auth';
import { useInlineSignIn } from './useInlineSignIn';

/** Which cache the global account fills, and the site login's marker address (own clientId). */
export interface GlobalTarget {
  readonly slot: CacheSlot;
  readonly markerAddress?: string;
}

type View = 'login' | 'connecting' | 'signing-in' | 'working';
type ParentMessage =
  | { type: 'AUTH_STATE'; loggedIn: false; pubkey: null; settled?: true }
  | { type: 'RESIZE'; state: 'modal' | 'button' }
  | { type: 'OPEN_NOSTR_SIGNER' }
  | { type: 'SIGN_IN_PROVIDER'; provider: string | null };

interface Deps {
  parentOrigin: string;
  nostrSigner: 'bunker' | 'extension' | null;
  poweredBy: boolean;
  onSignedIn: (km: KeyMaterial) => Promise<void>;
  setView: (view: View) => void;
  postToParent: (msg: ParentMessage) => void;
  onError: (title: string, message: string, code: string) => void;
  /** Sign out on this site (the user unpaired every identity from it). */
  onSignOut: () => void;
  /** Where the #37 backup marker is published. */
  publishRelays: string[];
  /** The user backed up their account in the popup (#87). */
  onBackedUp: () => void;
  /** The page chose the signer's own provider buttons over Web3Auth's panel (#113). */
  signInUi?: 'buttons';
  /** The provider the page remembers (#149): "Continue with Google" is readied at the Sign in button. */
  provider?: Provider;
}

export function useSharedSignIn({
  parentOrigin,
  nostrSigner,
  poweredBy,
  onSignedIn,
  setView,
  postToParent,
  onError,
  onSignOut,
  publishRelays,
  onBackedUp,
  signInUi,
  provider,
}: Deps) {
  const m = useMessages(setupErrorMessages);
  const [sheetOpen, setSheetOpen] = useState(false);
  // The inline sign-in's prewarm, set below (restore is defined before it).
  const prewarmRef = useRef(() => {});
  const targetRef = useRef<GlobalTarget>({ slot: SHARED_SLOT });
  // What this site's cache holds: its identities and the active one (#84).
  const [session, setSession] = useState<SharedSession | null>(null);
  // For Sign out: the page may ask as soon as it hears "signed in", before a re-render (#238).
  const hasSessionRef = useRef(false);
  // The restore found nothing: a provider the page names later is readied too (#277).
  const signedOutRef = useRef(false);
  useEffect(() => {
    if (provider && signInUi !== 'buttons' && signedOutRef.current) prewarmRef.current();
  }, [provider, signInUi]);
  const signedIn = useCallback(
    async (s: SharedSession) => {
      hasSessionRef.current = true;
      signedOutRef.current = false;
      setSession(s);
      await onSignedIn(s.km);
      if (!s.backedUp) return;
      // Every identity of this site counts as backed up (#37's marker, on every site).
      for (const i of s.cache.identities) {
        const key = keyMaterialFromSecret(i.secretKey).privateKeyBytes;
        void recordBackup(key, i.pubkey, s.backedUp, publishRelays).finally(() => key.fill(0));
      }
      onBackedUp();
    },
    [onSignedIn, publishRelays, onBackedUp]
  );

  const showButton = useCallback(() => {
    setSheetOpen(false);
    setView('login');
    postToParent({ type: 'RESIZE', state: 'button' });
  }, [setView, postToParent]);

  /** At load: this site's cache, or the Sign in button. */
  const restore = useCallback(
    async (isCancelled: () => boolean) => {
      const restored = await restoreSharedSession();
      if (isCancelled()) return;
      if (restored) await signedIn(restored);
      else {
        signedOutRef.current = true;
        if (provider && signInUi !== 'buttons') prewarmRef.current();
        setView('login');
        // Nothing to restore here (Safari wiped it, or never signed in): the page
        // stops waiting for its saved session at once, not after 10 s (#277).
        postToParent({ type: 'AUTH_STATE', loggedIn: false, pubkey: null, settled: true });
      }
    },
    [signedIn, setView, postToParent, provider, signInUi]
  );

  /** A failed sign-in, backup or manage; a failed manage keeps the current session. */
  const failed = useCallback(
    (e: unknown, managing: boolean) => {
      const failure = signInFailure((e as Error)?.message ?? '', m);
      if (failure === 'sign-out') return onSignOut();
      if (!managing) showButton();
      if (failure !== 'quiet') onError(failure.title, failure.message, failure.code);
    },
    [onSignOut, showButton, onError, m]
  );

  /**
   * "Continue with Google", and "Add or manage identities": runs in the click,
   * so the popup may open. A failed manage keeps the current session.
   */
  const google = useCallback(
    async (intent: 'sign-in' | 'backup' | 'manage' = 'sign-in') => {
      const { slot, markerAddress } = targetRef.current;
      const pending = signInGlobally(
        parentOrigin,
        {
          intent,
          ...(signInUi ? { ui: signInUi } : {}),
          ...(session ? { active: session.cache.active } : {}),
          ...(markerAddress ? { markerAddress } : {}),
        },
        slot
      );
      const managing = session !== null;
      setSheetOpen(false);
      if (!managing) {
        setView('signing-in');
        postToParent({ type: 'RESIZE', state: 'button' });
      }
      await pending.then(signedIn).catch((e: unknown) => failed(e, managing));
    },
    [parentOrigin, session, signedIn, setView, postToParent, failed, signInUi]
  );

  /** Another identity of this site (D14): the page sees it through onAuthChange. */
  const switchTo = useCallback(
    async (pubkey: string) => {
      const next = await switchSharedIdentity(pubkey, targetRef.current.slot);
      if (next) await signedIn(next);
    },
    [signedIn]
  );

  // Web3Auth's panel in the widget itself, the window only when needed (#122);
  // the signer's own buttons are window UI, so they keep the window.
  const inline = useInlineSignIn({
    site: parentOrigin,
    slot: () => targetRef.current.slot,
    setView,
    postToParent,
    onSession: signedIn,
    onFailed: (e) => failed(e, false),
    onCancel: showButton,
  });
  prewarmRef.current = inline.prewarm;

  /**
   * The widget's Sign in, or the page's NostrBridge.login(): Web3Auth's panel
   * straight away (#123), or with the signer's own buttons, the sheet that
   * opens their window.
   */
  /** "Continue with Google" for a remembered provider (#149): its window straight away. */
  const startWith = (p: Provider) => void inline.start(p);

  const openSheet = () => {
    if (signInUi !== 'buttons') return void inline.start();
    setSheetOpen(true);
    postToParent({ type: 'RESIZE', state: 'modal' });
  };

  const sheet =
    inline.view ??
    (sheetOpen
      ? createElement(SharedSignInSheet, {
          nostrSigner,
          poweredBy,
          // Only with the signer's own buttons: they're in the window.
          onGoogle: () => void google(),
          onNostrSigner: () => {
            showButton();
            postToParent({ type: 'OPEN_NOSTR_SIGNER' });
          },
          onCancel: showButton,
        })
      : null);

  const switcher = session
    ? createElement(IdentitySwitcher, {
        identities: session.cache.identities,
        active: session.cache.active,
        onSwitch: (pubkey: string) => void switchTo(pubkey),
        onManage: () => void google('manage'),
      })
    : null;

  /** Signed out on this site: forget what the cache held, and the page the provider (#149). */
  const forget = useCallback(() => {
    hasSessionRef.current = false;
    setSession(null);
    postToParent({ type: 'SIGN_IN_PROVIDER', provider: null });
  }, [postToParent]);

  /** "Back up now" (#37, #87): the popup opens at Backup; call from the click. */
  const backUp = useCallback(() => void google('backup'), [google]);

  /**
   * Own-clientId sites: opens a site login's cache (`siteSignedIn`: the login
   * was just confirmed; otherwise only within rule (B)'s window). True if it did.
   */
  const restoreIn = useCallback(
    async (target: GlobalTarget, siteSignedIn: boolean) => {
      const restored = await restoreSharedSession(target.slot, siteSignedIn);
      if (!restored) return false;
      targetRef.current = target;
      await signedIn(restored);
      return true;
    },
    [signedIn]
  );

  /** "Continue with your global account" on an own-clientId site; call from the click. */
  const continueGlobal = useCallback(
    (target: GlobalTarget) => {
      targetRef.current = target;
      return google('sign-in');
    },
    [google]
  );

  /** The cache this site's session uses, for Sign out (null: no global account here). */
  const currentSlot = useCallback(
    () => (hasSessionRef.current ? targetRef.current.slot : null),
    []
  );

  return {
    /** This site's grant (#272: its grants key and own-site marks), when signed in with it. */
    grant: session?.cache ?? null,
    restore,
    openSheet,
    startWith,
    /** The remembered provider's button, with Web3Auth's panel as the sign-in (#149). */
    shortcut: signInUi === 'buttons' ? undefined : provider,
    sheet,
    switcher,
    forget,
    backUp,
    restoreIn,
    continueGlobal,
    currentSlot,
    closePanel: inline.closePanel,
  };
}
