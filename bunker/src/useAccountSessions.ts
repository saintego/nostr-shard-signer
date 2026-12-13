// Coordinates multiple independent logins on one site (#307): cached Web3Auth
// accounts (useSharedSignIn) alongside an optional external Nostr signer
// (extension or bunker via WNJ). Keeps App.tsx under 500 lines (AGENTS.md).
import type { Web3Auth } from '@web3auth/modal';
import { npubEncode } from 'nostr-tools/nip19';
import { createElement, type ReactNode, type RefObject, useCallback, useRef } from 'react';
import { IdentitySwitcher } from './components/IdentitySwitcher';
import { buildAccountList, type SwitchableIdentity } from './lib/accountList';
import {
  keepExternalChoice,
  loadExternalChoice,
  resumeExternalChoice,
  saveExternalChoice,
} from './lib/externalAccount';
import { readProfile } from './lib/profileRead';
import { signOutOnThisSite } from './lib/sharedSignIn';
import type { KeyMaterial } from './lib/web3auth';
import type { AcceptedWnj } from './lib/wnjSession';
import type { KeyInfo, UserProfile, ViewName } from './types';
import type { useSharedSignIn } from './useSharedSignIn';
import type { useSiteAccount } from './useSiteAccount';

/** How long "Add another account" waits for the page's extension or bunker to answer. */
const ADD_EXTERNAL_WINDOW_MS = 10 * 60 * 1000;

/** The switcher's buttons (#307): what can be managed or added from here. */
function switcherActions(o: {
  readonly shared: boolean;
  readonly nostrSigner: 'bunker' | 'extension' | null;
  readonly wnjPubkey: string | null;
  readonly wnjActive: boolean;
  readonly manage?: () => void;
  readonly addAccount: () => void;
  readonly addExternal: () => void;
}) {
  return {
    onManage: o.wnjActive ? undefined : o.manage,
    onAddOAuth: o.shared ? o.addAccount : undefined,
    onAddExternal: o.nostrSigner && !o.wnjPubkey ? o.addExternal : undefined,
  };
}

interface Deps {
  readonly parentOrigin: string;
  readonly shared: boolean;
  readonly nostrSigner: 'bunker' | 'extension' | null;
  readonly publishRelays: string[];
  readonly privateKeyRef: RefObject<Uint8Array | null>;
  readonly web3authRef: RefObject<Web3Auth | null>;
  readonly sharedSignIn: ReturnType<typeof useSharedSignIn>;
  readonly siteAccount: ReturnType<typeof useSiteAccount>;
  readonly postToParent: (msg: Record<string, unknown>) => void;
  readonly setKeyInfo: (info: KeyInfo | null) => void;
  readonly setUserProfile: (profile: UserProfile) => void;
  readonly setBackupAsk: (ask: boolean) => void;
  readonly setView: (view: ViewName) => void;
  readonly onLoginSuccess: (
    km: KeyMaterial,
    w3aProfile?: { name?: string; picture?: string },
    restored?: boolean
  ) => Promise<void>;
  readonly resetActive: (reason: string) => void;
  readonly wnjPubkey: string | null;
  readonly setWnjPubkey: (pk: string | null) => void;
  readonly wnjActive: boolean;
  readonly setWnjActive: (active: boolean) => void;
}

export function useAccountSessions({
  parentOrigin,
  shared,
  nostrSigner,
  publishRelays,
  privateKeyRef,
  web3authRef,
  sharedSignIn,
  siteAccount,
  postToParent,
  setKeyInfo,
  setUserProfile,
  setBackupAsk,
  setView,
  onLoginSuccess,
  resetActive,
  wnjPubkey,
  setWnjPubkey,
  wnjActive,
  setWnjActive,
}: Deps) {
  const wnjPubkeyRef = useRef(wnjPubkey);
  wnjPubkeyRef.current = wnjPubkey;
  // The session to fall back to; cleared by Log out of all accounts as soon as it
  // forgets it, so the WNJ_DISCONNECT that answers it can't bring that session back.
  const sessionRef = useRef(sharedSignIn.session);
  sessionRef.current = sharedSignIn.session;
  // Until when the user's "Add another account" waits for the page's answer (#67).
  const addingExternalUntilRef = useRef(0);

  /** What the user chose about extension or bunker accounts here (lib/wnjSession). */
  const wnjTrust = useCallback(
    () => ({
      userAsked: Date.now() < addingExternalUntilRef.current,
      chosen: loadExternalChoice(parentOrigin),
    }),
    [parentOrigin]
  );
  const chooseExternal = useCallback(
    (pubkey: string) => saveExternalChoice(parentOrigin, { pubkey, active: true }),
    [parentOrigin]
  );
  const forgetExternal = useCallback(() => {
    addingExternalUntilRef.current = 0;
    saveExternalChoice(parentOrigin, null);
  }, [parentOrigin]);

  const activateWnj = useCallback(
    (pk: string, notify: 'use' | 'state') => {
      if (privateKeyRef.current) {
        resetActive('Switched account');
        privateKeyRef.current.fill(0);
        privateKeyRef.current = null;
      }
      setWnjPubkey(pk);
      setWnjActive(true);
      setBackupAsk(false);
      setKeyInfo({ publicKeyHex: pk, nsecStr: '', npubStr: npubEncode(pk) });
      setUserProfile({});
      postToParent(
        notify === 'use' ? { type: 'USE_WNJ' } : { type: 'AUTH_STATE', loggedIn: true, pubkey: pk }
      );
      setView('avatar');
      readProfile(pk, publishRelays)
        .then((profile) => {
          if (profile) setUserProfile(profile);
        })
        .catch(() => {
          /* ignore */
        });
    },
    [
      privateKeyRef,
      resetActive,
      setWnjPubkey,
      setWnjActive,
      setBackupAsk,
      setKeyInfo,
      setUserProfile,
      postToParent,
      setView,
      publishRelays,
    ]
  );

  const onWnjSession = useCallback(
    (accepted: AcceptedWnj) => {
      setWnjPubkey(accepted.pubkey);
      keepExternalChoice(parentOrigin, accepted);
      if (!accepted.activate) return;
      addingExternalUntilRef.current = 0; // answered
      activateWnj(accepted.pubkey, 'state');
    },
    [setWnjPubkey, parentOrigin, activateWnj]
  );

  const onWnjDisconnect = useCallback(
    (activeKeyHeld: boolean) => {
      setWnjPubkey(null);
      forgetExternal();
      if (activeKeyHeld) return; // #67: background external disconnect never ends a signer session
      resetActive('Logged out');
      setWnjActive(false);
      setBackupAsk(false);
      if (sessionRef.current) {
        void onLoginSuccess(sessionRef.current.km);
        return;
      }
      setKeyInfo(null);
      setUserProfile({});
      setView('login');
      postToParent({ type: 'AUTH_STATE', loggedIn: false, pubkey: null });
    },
    [
      setWnjPubkey,
      forgetExternal,
      resetActive,
      setWnjActive,
      setBackupAsk,
      onLoginSuccess,
      setKeyInfo,
      setUserProfile,
      setView,
      postToParent,
    ]
  );

  const finishLoggedOut = useCallback(() => {
    setKeyInfo(null);
    setBackupAsk(false);
    setUserProfile({});
    setView('login');
    postToParent({ type: 'AUTH_STATE', loggedIn: false, pubkey: null });
  }, [setKeyInfo, setBackupAsk, setUserProfile, setView, postToParent]);

  const clearAllSessions = useCallback(async () => {
    forgetExternal();
    resetActive('Logged out');
    await signOutOnThisSite(web3authRef.current, sharedSignIn.currentSlot());
    sharedSignIn.forget();
    sessionRef.current = null;
    siteAccount.forget();
    privateKeyRef.current?.fill(0);
    privateKeyRef.current = null;
    const hadWnj = wnjPubkeyRef.current !== null;
    setWnjPubkey(null);
    setWnjActive(false);
    setKeyInfo(null);
    setBackupAsk(false);
    setUserProfile({});
    setView('login');
    if (hadWnj) postToParent({ type: 'WNJ_LOGOUT' });
    else postToParent({ type: 'AUTH_STATE', loggedIn: false, pubkey: null });
  }, [
    forgetExternal,
    resetActive,
    web3authRef,
    sharedSignIn,
    siteAccount,
    privateKeyRef,
    setWnjPubkey,
    setWnjActive,
    setKeyInfo,
    setBackupAsk,
    setUserProfile,
    setView,
    postToParent,
  ]);

  const logoutWnjActive = useCallback(async () => {
    if (!sharedSignIn.session) {
      postToParent({ type: 'WNJ_LOGOUT' });
      return;
    }
    forgetExternal();
    setWnjPubkey(null);
    setWnjActive(false);
    postToParent({ type: 'WNJ_LOGOUT', keepSession: true });
    await onLoginSuccess(sharedSignIn.session.km);
  }, [
    sharedSignIn.session,
    forgetExternal,
    setWnjPubkey,
    setWnjActive,
    postToParent,
    onLoginSuccess,
  ]);

  const handleLogout = useCallback(async () => {
    if (wnjActive) return logoutWnjActive();
    resetActive('Logged out');
    privateKeyRef.current?.fill(0);
    privateKeyRef.current = null;
    if (shared && sharedSignIn.session) {
      const next = await sharedSignIn.signOutActive();
      if (next) return onLoginSuccess(next.km);
      // The last cached account: end Web3Auth's session too, as Log out did before #307 (D6).
      await signOutOnThisSite(web3authRef.current, null);
    } else {
      await signOutOnThisSite(web3authRef.current, sharedSignIn.currentSlot());
      sharedSignIn.forget();
      siteAccount.forget();
    }
    const external = wnjPubkeyRef.current;
    if (external) {
      resumeExternalChoice(parentOrigin, external);
      return activateWnj(external, 'use');
    }
    finishLoggedOut();
  }, [
    wnjActive,
    logoutWnjActive,
    shared,
    sharedSignIn,
    siteAccount,
    web3authRef,
    privateKeyRef,
    resetActive,
    onLoginSuccess,
    parentOrigin,
    activateWnj,
    finishLoggedOut,
  ]);

  const accountList = buildAccountList({
    accounts: sharedSignIn.session?.accounts ?? [],
    activeStoreKey: sharedSignIn.session?.cache.storeKey ?? null,
    activePubkey: sharedSignIn.session?.cache.active ?? null,
    wnjPubkey,
    wnjActive,
  });

  const handleSwitchAccount = (item: SwitchableIdentity) => {
    if (item.source !== 'external') return void sharedSignIn.switchTo(item.pubkey, item.storeKey);
    chooseExternal(item.pubkey); // the user's choice: a reload goes back to it
    activateWnj(item.pubkey, 'use');
  };

  const handleAddExternal = () => {
    addingExternalUntilRef.current = Date.now() + ADD_EXTERNAL_WINDOW_MS;
    postToParent({ type: 'OPEN_NOSTR_SIGNER' });
  };

  const showSwitcher =
    sharedSignIn.session !== null || (wnjActive && (shared || accountList.loginCount > 1));

  const identitySection: ReactNode = showSwitcher
    ? createElement(IdentitySwitcher, {
        identities: accountList.items,
        activeId: accountList.activeId,
        onSwitch: handleSwitchAccount,
        ...switcherActions({
          shared,
          nostrSigner,
          wnjPubkey,
          wnjActive,
          manage: sharedSignIn.session ? sharedSignIn.manage : undefined,
          addAccount: sharedSignIn.addAccount,
          addExternal: handleAddExternal,
        }),
        nostrSigner,
      })
    : siteAccount.bringOver;

  return {
    wnjPubkey,
    wnjTrust,
    onWnjSession,
    onWnjDisconnect,
    clearAllSessions,
    handleLogout,
    identitySection,
    /** Log out of all accounts, offered while more than one login is signed in here. */
    logoutAll: accountList.loginCount > 1 ? () => void clearAllSessions() : undefined,
  };
}
