import { type ReactNode, useState } from 'react';
import type { SetView } from '../hookTypes';
import { safariNoticeDue } from '../lib/safariNotice';
import type { KeyInfo, UserProfile, ViewName } from '../types';
import type { useConfirmations } from '../useConfirmations';
import type { useEvolustr } from '../useEvolustr';
import type { Grants } from '../useGrants';
import type { useKeyBackup } from '../useKeyBackup';
import type { useSignerSettings } from '../useSignerSettings';
import type { useSignerTab } from '../useSignerTab';
import { AvatarView } from './AvatarView';
import { ConfirmationView } from './ConfirmationView';
import { EvolustrSettings } from './EvolustrSettings';
import { KeyExportView } from './KeyExportView';
import { ProfileModal } from './ProfileModal';

const DEFAULT_AVATAR = 'https://robohash.org/nostr?set=set4&size=48x48';

interface Props {
  readonly view: ViewName;
  readonly setView: SetView;
  /** The host page. */
  readonly origin: string;
  readonly keyInfo: KeyInfo | null;
  /** False when an extension or bunker signs. */
  readonly holdsKey: boolean;
  /** What signs for an external account, for the text (#169). */
  readonly nostrSigner: 'bunker' | 'extension' | null;
  readonly profile: UserProfile;
  readonly profileLoading: boolean;
  readonly shared: boolean;
  readonly popupPrompts: boolean;
  readonly confirmations: ReturnType<typeof useConfirmations>;
  readonly settings: ReturnType<typeof useSignerSettings>;
  readonly backup: ReturnType<typeof useKeyBackup>;
  readonly evolustr: ReturnType<typeof useEvolustr>;
  /** Permission groups for this site (#272). */
  readonly grants: Grants;
  /** Signing or decrypting now: the avatar shows it. */
  readonly signing: boolean;
  readonly signerTab: ReturnType<typeof useSignerTab>;
  readonly identitySection?: ReactNode;
  /** Other logins are signed in on this site (#307): Log out of all accounts. */
  readonly onLogoutAll?: () => void;
  readonly onBackUp?: () => void;
  readonly onSaveProfile: (profile: UserProfile) => Promise<void>;
  readonly onLogout: () => void;
  /** The page asked for the "More" button (#221): it opens its own settings. */
  readonly onAppSettings?: () => void;
  /** The page opened the panel (`openPanel()`), not the user's click on the avatar. */
  readonly openedByPage: boolean;
  /** The user clicked the avatar. */
  readonly onUserOpen: () => void;
}

/** The signed-in user's views: a prompt, the key export, the profile panel, or the avatar. */
export function SignedInView({
  view,
  setView,
  origin,
  keyInfo,
  holdsKey,
  nostrSigner,
  profile,
  profileLoading,
  shared,
  popupPrompts,
  confirmations,
  settings,
  backup,
  evolustr,
  grants,
  signing,
  signerTab,
  identitySection,
  onLogoutAll,
  onBackUp,
  onSaveProfile,
  onLogout,
  onAppSettings,
  openedByPage,
  onUserOpen,
}: Props) {
  // With the dot, the avatar's click opens Activity (#272).
  const [openAt, setOpenAt] = useState<'account' | 'activity'>('account');
  if (view === 'confirm' && confirmations.pendingConf)
    return (
      <ConfirmationView
        pending={confirmations.pendingConf}
        confirmations={confirmations}
        origin={origin}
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
        profile={profile}
        profileLoading={profileLoading}
        publishRelays={settings.publishRelays}
        origin={origin}
        isWnjMode={!holdsKey}
        nostrSigner={nostrSigner}
        shared={shared}
        keyInWindow={popupPrompts}
        backupAsk={backup.backupAsk}
        onBackupLater={backup.handleBackupLater}
        onSaveProfile={onSaveProfile}
        onExportKey={backup.handleExportKey}
        onBackUp={onBackUp}
        onLogout={onLogout}
        onRelaysChange={settings.handleRelaysChange}
        grants={grants}
        popupPrompts={popupPrompts}
        initialTab={openedByPage ? 'account' : openAt}
        openedByPage={openedByPage}
        onClose={() => setView('avatar')}
        onOpenTab={signerTab.open}
        onAppSettings={onAppSettings}
        identitySection={identitySection}
        onLogoutAll={onLogoutAll}
        evolustrSection={
          <EvolustrSettings
            status={evolustr.status}
            apps={evolustr.apps}
            holdsNsec={holdsKey}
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
  const avatarUrl = profile.picture || DEFAULT_AVATAR;
  return (
    <AvatarView
      avatarUrl={avatarUrl}
      attention={backup.backupAsk || (holdsKey && safariNoticeDue())}
      unseen={holdsKey && grants.unseen}
      signing={signing}
      onClick={() => {
        onUserOpen();
        setOpenAt(holdsKey && grants.unseen ? 'activity' : 'account');
        grants.markSeen();
        setView('profile');
      }}
    />
  );
}
