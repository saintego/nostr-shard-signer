import type { Web3Auth } from '@web3auth/modal';
import { npubEncode } from 'nostr-tools/nip19';
import { useCallback, useEffect, useRef, useState } from 'react';
import { AvatarView } from './components/AvatarView';
import { ConfirmationView } from './components/ConfirmationView';
import { ErrorBanner } from './components/ErrorBanner';
import { EvolustrSettings } from './components/EvolustrSettings';
import { KeyExportView } from './components/KeyExportView';
import { LoadingOverlay } from './components/LoadingOverlay';
import { LoginView } from './components/LoginView';
import { NostrSignerCard } from './components/NostrSignerCard';
import { ProfileModal } from './components/ProfileModal';
import { shouldAskForBackup, syncBackupMarker } from './lib/backup';
import type { SignerPasskeys } from './lib/evolustr';
import { publishProfile } from './lib/nostr';
import type { Provider } from './lib/popupLogin';
import { profileRelays, readProfile } from './lib/profileRead';
import { safariNoticeDue } from './lib/safariNotice';
import { sharedClientIdFor, wantsSharedSignIn } from './lib/shared';
import { signOutOnThisSite } from './lib/sharedSignIn';
import type { GlobalLogin } from './lib/siteAccount';
import type { KeyMaterial } from './lib/web3auth';
import type { KeyInfo, UserProfile, ViewName } from './types';
import { useBootstrap } from './useBootstrap';
import { useConfirmations } from './useConfirmations';
import { useEvolustr } from './useEvolustr';
import { useKeyBackup } from './useKeyBackup';
import { useOwnSigner } from './useOwnSigner';
import { useProfileOffer } from './useProfileOffer';
import { useSharedSignIn } from './useSharedSignIn';
import { useSignerErrors } from './useSignerErrors';
import { useSignerMessages } from './useSignerMessages';
import { useSignerSettings } from './useSignerSettings';
import { useSignerTab } from './useSignerTab';
import { useSiteAccount } from './useSiteAccount'; // own-clientId sites (#83)
import { useViewSize } from './useViewSize';
import { useWeb3AuthLogin } from './useWeb3AuthLogin';

const DEFAULT_AVATAR = 'https://robohash.org/nostr?set=set4&size=48x48';

interface AppProps {
  parentOrigin: string;
  urlParams: {
    clientId: string;
    nostrSigner: 'bunker' | 'extension' | null;
    protocol: number;
    poweredBy: boolean;
    nostrOnly: boolean;
    returning?: boolean;
    provider?: Provider;
    ownSigner?: boolean; // the page remembers a sign-in here ("Sign in again", #149)
    globalLogin: GlobalLogin;
    signInUi?: 'buttons'; // own buttons, not Web3Auth's panel (#113)
  };
}

export function App({ parentOrigin, urlParams }: AppProps) {
  const { nostrSigner, protocol, poweredBy, nostrOnly } = urlParams;
  // Shared mode: no clientId from the page, so the signer's own project is
  // used (src/lib/shared.ts). Nostr-only pages get no Web3Auth at all.
  const sharedClientId = sharedClientIdFor(urlParams.clientId, nostrOnly, parentOrigin);
  // On the built-in block list: the page would get shared sign-in otherwise (#65).
  const blockedBuiltIn = !sharedClientId && wantsSharedSignIn(urlParams.clientId, nostrOnly);
  const shared = !!sharedClientId;
  const clientId = shared ? sharedClientId : nostrOnly ? '' : urlParams.clientId;
  // Sensitive prompts in a popup the page can't cover (#62): in shared mode any
  // site may embed the signer; self-hosters can turn it on everywhere.
  const popupPrompts = shared || import.meta.env.VITE_POPUP_CONFIRM === 'always';

  // ── View routing ──────────────────────────────────────────────────────────
  const [view, setView] = useState<ViewName>('loading');

  // ── Crypto material (private key in ref, display-safe in state) ───────────
  const privateKeyRef = useRef<Uint8Array | null>(null);
  const [keyInfo, setKeyInfo] = useState<KeyInfo | null>(null);
  const web3authRef = useRef<Web3Auth | null>(null);
  // The Sign in button shows on the registry's provisional answer; anything
  // that exposes the key (login, restored session) waits for this final one.
  const authFinalRef = useRef<Promise<boolean>>(Promise.resolve(false));

  // ── Profile and settings (persisted in localStorage) ──────────────────────
  const [userProfile, setUserProfile] = useState<UserProfile>({});
  const [profileLoading, setProfileLoading] = useState(false); // read from the relays after sign-in
  // The passkey step of an Evolustr prompt, answered from its click.
  const passkeysRef = useRef<SignerPasskeys | null>(null);
  // ── WNJ profile mode: set when bridge sends WNJ_SESSION ───────────────────────
  const [wnjPubkey, setWnjPubkey] = useState<string | null>(null);

  // ── Helpers ───────────────────────────────────────────────────────────────

  const postToParent = useCallback(
    (msg: Record<string, unknown>) => {
      if (!parentOrigin) return;
      window.parent.postMessage(msg, parentOrigin);
    },
    [parentOrigin]
  );

  const errors = useSignerErrors(nostrSigner, postToParent, setView);
  const { showError } = errors;
  const settings = useSignerSettings(parentOrigin);
  const { publishRelays } = settings;
  const backup = useKeyBackup({
    privateKeyRef,
    keyInfo,
    publishRelays,
    popupPrompts,
    shared,
    setView,
  });
  const { setBackupAsk } = backup;

  // After login succeeds, populate key state and fetch the Nostr profile.
  // w3aProfile carries the OAuth provider's name + picture (e.g. from Google),
  // offered for publishing when the identity has no profile yet (#202, #204).
  // Own-clientId sign-in: publish the sign-in name and picture? (#202)
  const profileOffer = useProfileOffer({
    postToParent,
    publishRelays,
    secretKey: () => privateKeyRef.current,
    onPublished: (p) => setUserProfile(p),
  });
  const { check: checkProfileOffer, clear: clearProfileOffer } = profileOffer;
  const onLoginSuccess = useCallback(
    async (km: KeyMaterial, w3aProfile?: { name?: string; picture?: string }) => {
      privateKeyRef.current = km.privateKeyBytes;
      setKeyInfo({ publicKeyHex: km.publicKeyHex, nsecStr: km.nsecStr, npubStr: km.npubStr });
      postToParent({ type: 'AUTH_SUCCESS', pubkey: km.publicKeyHex });
      setView('avatar'); // now, not after the profile: a late reset would close a panel the user opened
      setBackupAsk(shouldAskForBackup(km.publicKeyHex));
      // A backup made on another site or device counts here too.
      syncBackupMarker(km.privateKeyBytes, km.publicKeyHex, publishRelays).then((found) => {
        if (found) setBackupAsk(false);
      });

      setUserProfile({}); // not the previous identity's while this one's loads (#84)
      setProfileLoading(true);
      const profile = await readProfile(km.publicKeyHex, publishRelays).finally(() =>
        setProfileLoading(false)
      );
      // Only what's published (#204): the sign-in name and picture are offered
      // for publishing below, not shown as if they were the profile.
      setUserProfile(profile ?? {}); // another identity's profile must not stay (#84)
      clearProfileOffer();
      if (!profile) void checkProfileOffer(km.publicKeyHex, w3aProfile);
    },
    [postToParent, publishRelays, clearProfileOffer, checkProfileOffer, setBackupAsk]
  ); // publish relays, not the registry relays
  // Shared sign-in (#80): the widget's cache, or the global sign-in popup.
  const signerTab = useSignerTab(parentOrigin); // the signer in its own tab (#90)
  const sharedSignIn = useSharedSignIn({
    parentOrigin,
    nostrSigner,
    poweredBy,
    onSignedIn: onLoginSuccess,
    setView,
    postToParent,
    onError: showError,
    onSignOut: () => bridgeActionsRef.current.logout(),
    publishRelays,
    onBackedUp: () => setBackupAsk(false),
    signInUi: urlParams.signInUi,
    provider: urlParams.provider,
  });
  const ownSignerFlow = useOwnSigner({
    ownSigner: !!urlParams.ownSigner,
    parentOrigin,
    view,
    postToParent,
    closePanels: () => {
      web3authRef.current?.loginModal?.closeModal();
      sharedSignIn.closePanel();
    },
  }); // #72
  const siteAccount = useSiteAccount({
    parentOrigin,
    globalLogin: urlParams.globalLogin,
    global: sharedSignIn,
    onSiteOnly: onLoginSuccess,
    onCancel: () => {
      setView('login');
      postToParent({ type: 'RESIZE', state: 'button' });
    },
    postToParent,
    onBackupNeeded: () => setBackupAsk(true),
  });

  const confirmations = useConfirmations({
    parentOrigin,
    keyInfo,
    passkeysRef,
    tabConnected: signerTab.connected,
    setView,
  });
  const { pendingConf, rejectAllConfirmations } = confirmations;
  const evolustr = useEvolustr({
    keyInfo,
    wnjPubkey,
    publishRelays,
    shared,
    view,
    privateKeyRef,
    passkeysRef,
    afterConfirmViewRef: confirmations.afterConfirmViewRef,
    askEvolustr: confirmations.askEvolustr,
    postToParent,
  });
  const { lockEvolustr } = evolustr;

  // NostrBridge.login()/logout() handlers; set during render below, since the
  // callbacks are defined after the message handler.
  const bridgeActionsRef = useRef<{ connect: () => void; logout: () => void }>({
    connect: () => {},
    logout: () => {},
  });
  // NostrBridge.login() arrived while still loading: open once the button shows.
  const pendingLoginRef = useRef(false);

  useSignerMessages({
    parentOrigin,
    privateKeyRef,
    keyInfo,
    autoApproveKinds: settings.autoApproveKinds,
    publishRelays,
    popupPrompts,
    confirmations,
    evolustr,
    postToParent,
    noteSignedEvent: backup.noteSignedEvent,
    onWnjSession: (pk) => {
      setWnjPubkey(pk);
      setKeyInfo({ publicKeyHex: pk, nsecStr: '', npubStr: npubEncode(pk) });
      postToParent({ type: 'AUTH_STATE', loggedIn: true, pubkey: pk });
      setView('avatar');
      readProfile(pk, publishRelays)
        .then((profile) => {
          if (profile) setUserProfile(profile);
        })
        .catch(() => {
          /* ignore */
        });
    },
    onWnjDisconnect: () => {
      rejectAllConfirmations('Logged out');
      lockEvolustr();
      setWnjPubkey(null);
      setBackupAsk(false);
      setKeyInfo(null);
      setUserProfile({});
      setView('login');
      postToParent({ type: 'AUTH_STATE', loggedIn: false, pubkey: null });
    },
    onOpenLogin: () => {
      if (view === 'login') bridgeActionsRef.current.connect();
      else if (view === 'loading') pendingLoginRef.current = true;
    },
    onLogout: () => bridgeActionsRef.current.logout(),
  });

  const sheetShown = sharedSignIn.sheet !== null || ownSignerFlow.sheet !== null;
  useViewSize(view, errors.errorCollapsed, sheetShown, postToParent);

  useBootstrap({
    parentOrigin,
    protocol,
    clientId,
    shared,
    blockedBuiltIn,
    nostrSigner,
    web3authRef,
    authFinalRef,
    sharedSignIn,
    siteAccount,
    postToParent,
    setView,
    showError,
    failSetup: errors.failSetup,
    warnParent: errors.warnParent,
  });

  const { handleConnect, handleNostrSigner } = useWeb3AuthLogin({
    shared,
    nostrSigner,
    web3authRef,
    authFinalRef,
    sharedSignIn,
    siteAccount,
    postToParent,
    setView,
    showError,
  });

  const handleSignerCardHeight = useCallback(
    (height: number, card: number) => {
      postToParent({ type: 'RESIZE', state: 'modal', height, card });
    },
    [postToParent]
  );

  const handleSaveProfile = useCallback(
    async (profile: UserProfile) => {
      const pk = privateKeyRef.current;
      if (!pk || !keyInfo) throw new Error('Not authenticated');
      // The identity's own write relays too (#170).
      await publishProfile(profile, pk, await profileRelays(keyInfo.publicKeyHex, publishRelays));
      setUserProfile(profile);
    },
    [publishRelays, keyInfo]
  );

  const handleLogout = useCallback(async () => {
    if (wnjPubkey) {
      // WNJ profile mode: tell bridge to disconnect WNJ; bridge will send WNJ_DISCONNECT back.
      postToParent({ type: 'WNJ_LOGOUT' });
      return;
    }
    rejectAllConfirmations('Logged out');
    lockEvolustr();
    await signOutOnThisSite(web3authRef.current, sharedSignIn.currentSlot());
    sharedSignIn.forget();
    siteAccount.forget();
    privateKeyRef.current?.fill(0); // zero the key material before dropping the reference
    privateKeyRef.current = null;
    setKeyInfo(null);
    setBackupAsk(false);
    setUserProfile({});
    setView('login');
    postToParent({ type: 'AUTH_STATE', loggedIn: false, pubkey: null });
  }, [
    postToParent,
    wnjPubkey,
    rejectAllConfirmations,
    sharedSignIn,
    siteAccount,
    lockEvolustr,
    setBackupAsk,
  ]); // sharedSignIn: its current slot (#117)

  bridgeActionsRef.current = { connect: handleConnect, logout: handleLogout };

  useEffect(() => {
    if (view !== 'login' || !pendingLoginRef.current) return;
    pendingLoginRef.current = false;
    handleConnect();
  }, [view, handleConnect]);

  // ── Render ─────────────────────────────────────────────────────────────────

  if (siteAccount.choice) return siteAccount.choice; // #83: asked while the view is still 'loading'
  if (profileOffer.view && view === 'avatar') return profileOffer.view;
  if (view === 'loading' || view === 'signing-in' || view === 'working')
    return <LoadingOverlay onCard={view === 'working'} />;
  if (view === 'error' && errors.error) {
    return (
      <ErrorBanner
        msg={errors.error.msg}
        detail={errors.error.detail}
        collapsed={errors.errorCollapsed}
        onDismiss={() => {
          // After a failed login, Web3Auth still works: back to the button.
          if (web3authRef.current) setView('login');
          else errors.setErrorCollapsed(true);
        }}
        onExpand={() => errors.setErrorCollapsed(false)}
      />
    );
  }
  if (ownSignerFlow.sheet) return ownSignerFlow.sheet;
  if (sharedSignIn.sheet) return sharedSignIn.sheet;
  const shortcut = shared ? sharedSignIn.shortcut : undefined; // "Continue with Google" (#149)
  if (view === 'login')
    return (
      <LoginView
        onConnect={() => handleConnect('sign-in')}
        onSignUp={!shared && clientId ? () => handleConnect('sign-up') : undefined}
        notice={errors.setupError}
        again={urlParams.returning}
        onProvider={shortcut ? () => sharedSignIn.startWith(shortcut) : undefined}
        provider={shortcut}
      />
    );
  // Web3Auth's modal is open and draws its own UI over the iframe; under that
  // sheet, offer the parent page's Nostr signer (if any) and link the library
  // (unless the host page turned the link off).
  if (view === 'connecting') {
    return (
      <NostrSignerCard
        kind={nostrSigner}
        poweredBy={poweredBy}
        onClick={handleNostrSigner}
        onHeight={handleSignerCardHeight}
        ownSigner={ownSignerFlow.link}
      />
    );
  }

  if (view === 'confirm' && pendingConf)
    return (
      <ConfirmationView
        pending={pendingConf}
        confirmations={confirmations}
        origin={parentOrigin}
        ownPubkey={keyInfo?.publicKeyHex}
        inWindow={popupPrompts || signerTab.connected}
      />
    );

  if (view === 'export' && keyInfo) {
    return (
      <KeyExportView
        nsecStr={keyInfo.nsecStr}
        npubStr={keyInfo.npubStr}
        onEncrypt={backup.handleEncryptBackup}
        onBackedUp={backup.handleBackedUp}
        onBack={() => setView('profile')}
        shared={shared}
      />
    );
  }

  if (view === 'profile' && keyInfo) {
    return (
      <ProfileModal
        keyInfo={keyInfo}
        profile={userProfile}
        profileLoading={profileLoading}
        publishRelays={publishRelays}
        autoApproveKinds={settings.autoApproveKinds}
        origin={parentOrigin}
        isWnjMode={!!wnjPubkey}
        shared={shared}
        keyInWindow={popupPrompts}
        backupAsk={backup.backupAsk}
        onBackupLater={backup.handleBackupLater}
        onSaveProfile={handleSaveProfile}
        onExportKey={backup.handleExportKey}
        onBackUp={shared ? sharedSignIn.backUp : undefined}
        onLogout={handleLogout}
        onRelaysChange={settings.handleRelaysChange}
        onAutoApproveChange={settings.handleAutoApproveChange}
        onClose={() => setView('avatar')}
        onOpenTab={signerTab.open}
        identitySection={sharedSignIn.switcher ?? siteAccount.bringOver}
        evolustrSection={
          <EvolustrSettings
            status={evolustr.status}
            apps={evolustr.apps}
            holdsNsec={!wnjPubkey}
            custody={evolustr.custody}
            shared={shared}
            busy={evolustr.busy}
            message={evolustr.message}
            onForgetApp={evolustr.handleForgetApp}
            onAddPasskey={evolustr.handleEvolustrPasskey}
          />
        }
      />
    );
  }

  // Default: avatar view
  const avatarUrl = userProfile.picture || DEFAULT_AVATAR;
  return (
    <AvatarView
      avatarUrl={avatarUrl}
      attention={backup.backupAsk || (!wnjPubkey && safariNoticeDue())}
      onClick={() => setView('profile')}
    />
  );
}
