import type { Web3Auth } from '@web3auth/modal';
import { useCallback, useEffect, useRef, useState } from 'react';
import { ErrorBanner } from './components/ErrorBanner';
import { LoadingOverlay } from './components/LoadingOverlay';
import { SignedInView } from './components/SignedInView';
import { SignInView } from './components/SignInView';
import { shouldAskForBackup, syncBackupMarker } from './lib/backup';
import type { SignerPasskeys } from './lib/evolustr';
import { backgroundExternalChoice } from './lib/externalAccount';
import type { GrantTarget } from './lib/groups';
import { heldKeyFor, sameSecretKey } from './lib/identity';
import { publishProfile } from './lib/nostr';
import type { Provider } from './lib/popupLogin';
import { profileRelays, readProfile } from './lib/profileRead';
import { signInMode } from './lib/shared';
import type { GlobalLogin } from './lib/siteAccount';
import type { KeyMaterial } from './lib/web3auth';
import type { KeyInfo, UserProfile, ViewName } from './types';
import { useAccountSessions } from './useAccountSessions';
import { useAppSettings } from './useAppSettings';
import { useBootstrap } from './useBootstrap';
import { useConfirmations } from './useConfirmations';
import { useEvolustr } from './useEvolustr';
import { useExtensionNotice } from './useExtensionNotice';
import { useGrants } from './useGrants'; // permission groups (#272)
import { useKeyBackup } from './useKeyBackup';
import { useOpenPanel } from './useOpenPanel';
import { useOwnSigner } from './useOwnSigner';
import { useProfileOffer } from './useProfileOffer';
import { useReturning } from './useReturning';
import { useSharedSignIn } from './useSharedSignIn';
import { useSignerErrors } from './useSignerErrors';
import { useSignerMessages } from './useSignerMessages';
import { useSignerSettings } from './useSignerSettings';
import { useSignerTab } from './useSignerTab';
import { useSiteAccount } from './useSiteAccount'; // own-clientId sites (#83)
import { useViewSize } from './useViewSize';
import { useWeb3AuthLogin } from './useWeb3AuthLogin';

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
    declared?: readonly GrantTarget[]; // the groups the app says it needs (#286)
    appSettings?: boolean; // the page asked for the "More" button (#221)
  };
}

/** No groups declared: one array, so hooks see the same value each render. */
const NONE_DECLARED: readonly GrantTarget[] = [];
const BUSY_VIEWS = new Set<ViewName>(['loading', 'signing-in', 'working']);

export function App({ parentOrigin, urlParams }: AppProps) {
  const { nostrSigner, protocol, poweredBy, nostrOnly, declared = NONE_DECLARED } = urlParams;
  const { shared, clientId, blockedBuiltIn } = signInMode(
    urlParams.clientId,
    nostrOnly,
    parentOrigin
  );
  // Sensitive prompts in a popup the page can't cover (#62): in shared mode any
  // site may embed the signer; self-hosters can turn it on everywhere.
  // "Sign in again" / "Continue with Google": the address, then the bridge's message (#277).
  const returning = useReturning(
    { returning: !!urlParams.returning, provider: urlParams.provider },
    parentOrigin
  );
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
  // ── WNJ external account: kept alongside Web3Auth accounts (#307) ─────────
  const [wnjPubkey, setWnjPubkey] = useState<string | null>(null);
  const [wnjActive, setWnjActive] = useState(false);
  // Rejects pending confirmations & locks Evolustr before switching accounts (#307).
  const resetActiveRef = useRef<() => void>(() => {});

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
    async (km: KeyMaterial, w3aProfile?: { name?: string; picture?: string }, restored = false) => {
      const previous = privateKeyRef.current;
      const switchingKey = previous !== null && !sameSecretKey(previous, km.privateKeyBytes);
      if (switchingKey || wnjActive) resetActiveRef.current();
      privateKeyRef.current = heldKeyFor(previous, km.privateKeyBytes); // its own copy (#307)
      // The user picked this account: an extension or bunker stays listed, not in use.
      if (!restored) backgroundExternalChoice(parentOrigin);
      setWnjActive(false);
      setKeyInfo({ publicKeyHex: km.publicKeyHex, nsecStr: km.nsecStr, npubStr: km.npubStr });
      postToParent({
        type: 'AUTH_SUCCESS',
        pubkey: km.publicKeyHex,
        ...(restored ? { restored: true } : {}),
      });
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
    [
      postToParent,
      publishRelays,
      clearProfileOffer,
      checkProfileOffer,
      setBackupAsk,
      wnjActive,
      parentOrigin,
    ]
  ); // publish relays, not the registry relays
  // Shared sign-in (#80): the widget's cache, or the global sign-in popup.
  const signerTab = useSignerTab(parentOrigin); // the signer in its own tab (#90)
  const hasActiveAccount = useCallback(
    () => privateKeyRef.current !== null || wnjActive,
    [wnjActive]
  );
  const sharedSignIn = useSharedSignIn({
    parentOrigin,
    nostrSigner,
    poweredBy,
    onSignedIn: onLoginSuccess,
    hasActiveAccount,
    setView,
    postToParent,
    onError: showError,
    onSignOut: () => bridgeActionsRef.current.logout(),
    publishRelays,
    onBackedUp: () => setBackupAsk(false),
    signInUi: urlParams.signInUi,
    provider: returning.provider,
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

  // What this site may do, per group (#272). Only for keys the signer holds:
  // an extension or bunker answers the page itself (D20).
  const grants = useGrants({
    origin: parentOrigin,
    keyInfo,
    external: wnjActive,
    grant: wnjActive ? null : sharedSignIn.grant,
    popupPrompts,
    declared,
  });
  const [signing, setSigning] = useState(0); // the avatar shows it
  const onSigning = useCallback((delta: number) => setSigning((n) => Math.max(0, n + delta)), []);
  const confirmations = useConfirmations({
    parentOrigin,
    keyInfo,
    passkeysRef,
    tabConnected: signerTab.connected,
    setView,
    onGroupAnswer: grants.answerGroup,
  });
  const { rejectAllConfirmations } = confirmations;
  const evolustr = useEvolustr({
    keyInfo,
    wnjPubkey: wnjActive ? wnjPubkey : null,
    publishRelays,
    shared,
    view,
    privateKeyRef,
    passkeysRef,
    afterConfirmViewRef: confirmations.afterConfirmViewRef,
    askEvolustr: confirmations.askEvolustr,
    postToParent,
    syncRef: grants.syncRef, // the app key's prompt follows the Sync group (#241)
  });
  const { lockEvolustr } = evolustr;
  const resetActive = useCallback(
    (reason: string) => {
      rejectAllConfirmations(reason);
      lockEvolustr();
    },
    [rejectAllConfirmations, lockEvolustr]
  );
  resetActiveRef.current = () => resetActive('Switched account');

  const sessions = useAccountSessions({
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
  });

  // NostrBridge.login()/logout() handlers; set during render below, since the
  // callbacks are defined after the message handler.
  const bridgeActionsRef = useRef<{ connect: () => void; logout: () => void }>({
    connect: () => {},
    logout: () => {},
  });
  // NostrBridge.login() arrived while still loading: open once the button shows.
  const pendingLoginRef = useRef(false);

  const sheet = ownSignerFlow.sheet ?? sharedSignIn.sheet;
  // Shown in the avatar's or button's place.
  const inPlace = [sheet, siteAccount.choice, profileOffer.view].some(Boolean);
  const panel = useOpenPanel(view, inPlace, setView);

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
    grants,
    declared,
    onSigning,
    wnjTrust: sessions.wnjTrust,
    onWnjSession: sessions.onWnjSession,
    onWnjDisconnect: sessions.onWnjDisconnect,
    onOpenLogin: () => {
      if (view === 'login') bridgeActionsRef.current.connect();
      else if (view === 'loading') pendingLoginRef.current = true;
    },
    onOpenPanel: panel.onOpenPanel,
    onLogout: () => bridgeActionsRef.current.logout(),
  });

  const extensionNotice = useExtensionNotice(parentOrigin, view, inPlace, postToParent); // #327
  useViewSize(
    view,
    { errorCollapsed: errors.errorCollapsed, sheet: !!sheet, notice: !!extensionNotice },
    postToParent
  );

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

  const openAppSettings = useAppSettings(urlParams.appSettings, postToParent, setView);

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

  bridgeActionsRef.current = {
    connect: handleConnect,
    logout: () => void sessions.clearAllSessions(),
  };

  useEffect(() => {
    if (view !== 'login' || !pendingLoginRef.current) return;
    pendingLoginRef.current = false;
    handleConnect();
  }, [view, handleConnect]);

  // ── Render ─────────────────────────────────────────────────────────────────

  if (siteAccount.choice) return siteAccount.choice; // #83: asked while the view is still 'loading'
  if (profileOffer.view && view === 'avatar') return profileOffer.view;
  if (BUSY_VIEWS.has(view)) return <LoadingOverlay onCard={view === 'working'} />;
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
  const instead = [sheet, extensionNotice].find(Boolean);
  if (instead) return instead;
  if (view === 'login' || view === 'connecting')
    return (
      <SignInView
        connecting={view === 'connecting'}
        shared={shared}
        clientId={clientId}
        nostrSigner={nostrSigner}
        poweredBy={poweredBy}
        returning={returning.returning}
        setupError={errors.setupError}
        sharedSignIn={sharedSignIn}
        ownSignerLink={ownSignerFlow.link}
        onConnect={handleConnect}
        onNostrSigner={handleNostrSigner}
        onHeight={handleSignerCardHeight}
      />
    );
  return (
    <SignedInView
      view={view}
      setView={setView}
      origin={parentOrigin}
      keyInfo={keyInfo}
      holdsKey={!wnjActive}
      profile={userProfile}
      profileLoading={profileLoading}
      shared={shared}
      popupPrompts={popupPrompts}
      confirmations={confirmations}
      settings={settings}
      backup={backup}
      evolustr={evolustr}
      grants={grants}
      signing={signing > 0}
      signerTab={signerTab}
      identitySection={sessions.identitySection}
      onBackUp={shared && !wnjActive ? sharedSignIn.backUp : undefined}
      onSaveProfile={handleSaveProfile}
      onLogout={sessions.handleLogout}
      onLogoutAll={sessions.logoutAll}
      nostrSigner={nostrSigner}
      onAppSettings={openAppSettings}
      openedByPage={panel.byPage}
      onUserOpen={panel.onUserOpen}
    />
  );
}
