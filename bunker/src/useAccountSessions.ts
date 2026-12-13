// Coordinates multiple independent logins on one site (#307): cached Web3Auth
// accounts (useSharedSignIn) alongside an optional external Nostr signer
// (extension or bunker via WNJ). Keeps App.tsx under 500 lines (AGENTS.md).
import type { Web3Auth } from '@web3auth/modal';
import { npubEncode } from 'nostr-tools/nip19';
import { createElement, type ReactNode, type RefObject, useCallback, useRef } from 'react';
import { IdentitySwitcher } from './components/IdentitySwitcher';
import { buildAccountList, type SwitchableIdentity } from './lib/accountList';
import { readProfile } from './lib/profileRead';
import { signOutOnThisSite } from './lib/sharedSignIn';
import type { KeyMaterial } from './lib/web3auth';
import type { KeyInfo, UserProfile, ViewName } from './types';
import type { useSharedSignIn } from './useSharedSignIn';
import type { useSiteAccount } from './useSiteAccount';

interface Deps {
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
  readonly expectingWnjRef: RefObject<boolean>;
}

export function useAccountSessions({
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
  expectingWnjRef,
}: Deps) {
  const wnjPubkeyRef = useRef(wnjPubkey);
  wnjPubkeyRef.current = wnjPubkey;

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
    (pk: string, activate: boolean) => {
      expectingWnjRef.current = false;
      setWnjPubkey(pk);
      if (activate) activateWnj(pk, 'state');
    },
    [expectingWnjRef, setWnjPubkey, activateWnj]
  );

  const onWnjDisconnect = useCallback(
    (activeKeyHeld: boolean) => {
      setWnjPubkey(null);
      if (activeKeyHeld) return; // #67: background external disconnect never ends a signer session
      resetActive('Logged out');
      setWnjActive(false);
      setBackupAsk(false);
      if (sharedSignIn.session) {
        void onLoginSuccess(sharedSignIn.session.km);
        return;
      }
      setKeyInfo(null);
      setUserProfile({});
      setView('login');
      postToParent({ type: 'AUTH_STATE', loggedIn: false, pubkey: null });
    },
    [
      setWnjPubkey,
      resetActive,
      setWnjActive,
      setBackupAsk,
      sharedSignIn.session,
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
    resetActive('Logged out');
    await signOutOnThisSite(web3authRef.current, sharedSignIn.currentSlot());
    sharedSignIn.forget();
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
    setWnjPubkey(null);
    setWnjActive(false);
    postToParent({ type: 'WNJ_LOGOUT', keepSession: true });
    await onLoginSuccess(sharedSignIn.session.km);
  }, [sharedSignIn.session, setWnjPubkey, setWnjActive, postToParent, onLoginSuccess]);

  const handleLogout = useCallback(async () => {
    if (wnjActive) return logoutWnjActive();
    resetActive('Logged out');
    privateKeyRef.current?.fill(0);
    privateKeyRef.current = null;
    if (shared && sharedSignIn.session) {
      const next = await sharedSignIn.signOutActive();
      if (next) return onLoginSuccess(next.km);
    } else {
      await signOutOnThisSite(web3authRef.current, sharedSignIn.currentSlot());
      sharedSignIn.forget();
      siteAccount.forget();
    }
    if (wnjPubkeyRef.current) return activateWnj(wnjPubkeyRef.current, 'use');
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
    if (item.source === 'external') activateWnj(item.pubkey, 'use');
    else void sharedSignIn.switchTo(item.pubkey, item.storeKey);
  };

  const handleAddExternal = () => {
    expectingWnjRef.current = true;
    postToParent({ type: 'OPEN_NOSTR_SIGNER' });
  };

  const showSwitcher =
    sharedSignIn.session !== null || (wnjActive && (shared || accountList.loginCount > 1));

  const identitySection: ReactNode = showSwitcher
    ? createElement(IdentitySwitcher, {
        identities: accountList.items,
        activeId: accountList.activeId,
        onSwitch: handleSwitchAccount,
        onManage: !wnjActive && sharedSignIn.session ? sharedSignIn.manage : undefined,
        onAddOAuth: shared ? sharedSignIn.addAccount : undefined,
        onAddExternal: nostrSigner && !wnjPubkey ? handleAddExternal : undefined,
        nostrSigner,
      })
    : siteAccount.bringOver;

  return {
    wnjPubkey,
    onWnjSession,
    onWnjDisconnect,
    clearAllSessions,
    handleLogout,
    identitySection,
    hasOtherAccounts: accountList.loginCount > 1,
  };
}
