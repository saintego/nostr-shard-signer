import { type ReactNode, useState } from 'react';
import { useMessages } from '../lib/useMessages';
import type { KeyInfo, UserProfile } from '../types';
import { AccountTab } from './AccountTab';
import { ExternalAccount } from './ExternalAccount';
import { KeysTab } from './KeysTab';
import { OpenInTab } from './OpenInTab';
import { profileModalMessages } from './ProfileModalMessages';
import { ProfileTab } from './ProfileTab';
import { SettingsTab } from './SettingsTab';
import { useProfileForm } from './useProfileForm';

const TABS = ['account', 'profile', 'keys', 'settings'] as const;

interface Props {
  keyInfo: KeyInfo;
  profile: UserProfile;
  publishRelays: string[];
  autoApproveKinds: Set<number>;
  /** The host page; auto-approve settings apply to it only. */
  origin: string;
  isWnjMode?: boolean;
  /** Signed in through the shared project (src/lib/shared.ts), not the app's own. */
  shared?: boolean;
  /** The secret key is shown only in the signer's window (#62, #130), not here. */
  keyInWindow?: boolean;
  /** The user hasn't backed up their key yet: show the backup banner. */
  backupAsk?: boolean;
  onBackupLater?: () => void;
  onSaveProfile: (profile: UserProfile) => Promise<void>;
  onExportKey: () => void;
  /** Shared sign-in: "Back up now" backs up the whole account in the popup (#87). */
  onBackUp?: () => void;
  onLogout: () => void;
  onRelaysChange: (relays: string[]) => void;
  onAutoApproveChange: (kinds: Set<number>) => void;
  onClose: () => void;
  /** App data keys (Evolustr), shown in the settings. */
  evolustrSection?: ReactNode;
  /** Opens the signer in its own tab (#90); call from the click. */
  onOpenTab?: () => void;
  /** This site's identities and switching (#84), shared sign-in only. */
  identitySection?: ReactNode;
  /** The identity's profile is still being read from the relays. */
  profileLoading?: boolean;
}

export function ProfileModal({
  keyInfo,
  profile,
  publishRelays,
  autoApproveKinds,
  origin,
  isWnjMode = false,
  shared = false,
  keyInWindow = false,
  backupAsk = false,
  onBackupLater,
  onSaveProfile,
  onExportKey,
  onBackUp,
  onLogout,
  onOpenTab,
  onRelaysChange,
  onAutoApproveChange,
  onClose,
  evolustrSection,
  identitySection,
  profileLoading = false,
}: Props) {
  const m = useMessages(profileModalMessages);
  const [activeTab, setActiveTab] = useState<(typeof TABS)[number]>('account');
  const form = useProfileForm(profile, onSaveProfile);
  const [nsecVisible, setNsecVisible] = useState(false);
  const tabNames = {
    account: m.tabAccount,
    profile: m.tabProfile,
    keys: m.tabKeys,
    settings: m.tabSettings,
  };

  return (
    <div id="view-profile" className="view active modal-view">
      <div className="modal-header">
        <h3>{m.title}</h3>
        <button type="button" className="np-icon-button" onClick={onClose} aria-label={m.close}>
          ✕
        </button>
      </div>

      {backupAsk && !isWnjMode && (
        <div className="np-message np-warning backup-banner">
          <p>{m.backupAsk}</p>
          <div className="backup-banner-actions">
            <button type="button" className="np-button np-filled" onClick={onBackUp ?? onExportKey}>
              {m.backupNow}
            </button>
            <button type="button" className="np-button np-outlined" onClick={onBackupLater}>
              {m.later}
            </button>
          </div>
        </div>
      )}

      {isWnjMode ? (
        <ExternalAccount
          keyInfo={keyInfo}
          profile={profile}
          evolustrSection={evolustrSection}
          onOpenTab={onOpenTab}
          onLogout={onLogout}
        />
      ) : (
        <>
          <div className="np-tabs tab-bar" role="tablist">
            {TABS.map((tab) => (
              <button
                key={tab}
                type="button"
                role="tab"
                aria-selected={activeTab === tab}
                className="np-tab"
                onClick={() => setActiveTab(tab)}
              >
                {tabNames[tab]}
              </button>
            ))}
          </div>

          {/* (#132): switching, back up, log out */}
          {activeTab === 'account' && (
            <AccountTab
              identitySection={identitySection}
              onBackUp={onBackUp}
              onLogout={onLogout}
              extra={<OpenInTab onOpenTab={onOpenTab} />}
              keepsSignIn
            />
          )}
          {activeTab === 'profile' && <ProfileTab form={form} loading={profileLoading} />}
          {activeTab === 'keys' && (
            <KeysTab
              keyInfo={keyInfo}
              shared={shared}
              keyInWindow={keyInWindow}
              nsecVisible={nsecVisible}
              onNsecVisible={setNsecVisible}
              onExportKey={onExportKey}
            />
          )}
          {activeTab === 'settings' && (
            <SettingsTab
              keyInfo={keyInfo}
              origin={origin}
              publishRelays={publishRelays}
              autoApproveKinds={autoApproveKinds}
              onRelaysChange={onRelaysChange}
              onAutoApproveChange={onAutoApproveChange}
              evolustrSection={evolustrSection}
            />
          )}
        </>
      )}
    </div>
  );
}
