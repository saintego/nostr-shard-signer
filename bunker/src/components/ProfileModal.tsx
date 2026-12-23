import { type MouseEvent, type ReactNode, useRef, useState } from 'react';
import { OpenedByPageContext, useClickDelay } from '../lib/clickGuard';
import { useMessages } from '../lib/useMessages';
import type { KeyInfo, UserProfile } from '../types';
import { AccountTab } from './AccountTab';
import { ExternalAccount } from './ExternalAccount';
import { KeysTab } from './KeysTab';
import { OpenInTab } from './OpenInTab';
import { profileModalMessages } from './ProfileModalMessages';
import { ProfileTab } from './ProfileTab';
import { SettingsTab } from './SettingsTab';
import { ActivityTab } from './ActivityTab';
import { activityMessages } from './ActivityMessages';
import type { Grants } from '../useGrants';
import { useProfileForm } from './useProfileForm';

const hostOf = (origin: string) => {
  try {
    return new URL(origin).host;
  } catch {
    return origin;
  }
};

const TABS = ['account', 'profile', 'keys', 'settings', 'activity'] as const;

interface Props {
  keyInfo: KeyInfo;
  profile: UserProfile;
  publishRelays: string[];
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
  onClose: () => void;
  /** App data keys (Evolustr), shown in the settings. */
  evolustrSection?: ReactNode;
  /** Opens the signer in its own tab (#90); call from the click. */
  onOpenTab?: () => void;
  /** This site's identities and switching (#84), shared sign-in only. */
  identitySection?: ReactNode;
  /** The identity's profile is still being read from the relays. */
  profileLoading?: boolean;
  /** Permission groups for this site (#272). */
  grants: Grants;
  /** Shared sign-in: sensitive choices go through the signer's popup. */
  popupPrompts?: boolean;
  /** What signs for an external account, for the text (#169). */
  nostrSigner?: 'bunker' | 'extension' | null;
  /** The tab to open at: Activity from the avatar's dot (#272). */
  initialTab?: (typeof TABS)[number];
  /** Other logins are signed in on this site (#307): Log out of all accounts. */
  onLogoutAll?: () => void;
  /** The page asked for the "More" button (#221): it opens its own settings. */
  onAppSettings?: () => void;
  /** The page opened the panel (`openPanel()`), so a click may not be meant (#221). */
  openedByPage?: boolean;
}

export function ProfileModal({
  keyInfo,
  profile,
  publishRelays,
  origin,
  isWnjMode = false,
  nostrSigner = null,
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
  onClose,
  evolustrSection,
  identitySection,
  profileLoading = false,
  grants,
  popupPrompts = false,
  initialTab = 'account',
  onLogoutAll,
  onAppSettings,
  openedByPage = false,
}: Props) {
  const m = useMessages(profileModalMessages);
  const am = useMessages(activityMessages);
  const [activeTab, setActiveTab] = useState<(typeof TABS)[number]>(initialTab);
  const form = useProfileForm(profile, onSaveProfile);
  const [nsecVisible, setNsecVisible] = useState(false);
  const tabNames = {
    account: m.tabAccount,
    profile: m.tabProfile,
    keys: m.tabKeys,
    settings: m.tabSettings,
    activity: am.tab,
  };

  const panelRef = useRef<HTMLDivElement>(null);
  const clickable = useClickDelay(panelRef, openedByPage);
  const dropEarlyClick = (e: MouseEvent) => {
    if (clickable) return;
    e.preventDefault();
    e.stopPropagation();
  };

  return (
    <OpenedByPageContext.Provider value={openedByPage}>
      <div
        ref={panelRef}
        id="view-profile"
        className="view active modal-view"
        data-clickable={clickable}
        onClickCapture={dropEarlyClick}
      >
        <div className="modal-header">
          <h3>{m.title}</h3>
          {/* No tabs with an extension or bunker: More goes here. */}
          {isWnjMode && onAppSettings && (
            <button type="button" className="str-button str-text str-small" onClick={onAppSettings}>
              {m.more}
            </button>
          )}
          <button type="button" className="str-icon-button" onClick={onClose} aria-label={m.close}>
            ✕
          </button>
        </div>

        {backupAsk && !isWnjMode && (
          <div className="str-message str-warning backup-banner">
            <p>{m.backupAsk}</p>
            <div className="backup-banner-actions">
              <button
                type="button"
                className="str-button str-filled"
                onClick={onBackUp ?? onExportKey}
              >
                {m.backupNow}
              </button>
              <button type="button" className="str-button str-outlined" onClick={onBackupLater}>
                {m.later}
              </button>
            </div>
          </div>
        )}

        {isWnjMode ? (
          <ExternalAccount
            keyInfo={keyInfo}
            profile={profile}
            nostrSigner={nostrSigner}
            identitySection={identitySection}
            evolustrSection={evolustrSection}
            onOpenTab={onOpenTab}
            onLogout={onLogout}
            onLogoutAll={onLogoutAll}
          />
        ) : (
          <>
            <div className="str-tabs tab-bar">
              <div className="tab-list" role="tablist">
                {TABS.map((tab) => (
                  <button
                    key={tab}
                    type="button"
                    role="tab"
                    aria-selected={activeTab === tab}
                    className="str-tab"
                    onClick={() => setActiveTab(tab)}
                  >
                    {tabNames[tab]}
                  </button>
                ))}
              </div>
              {/* Looks like a tab, but the page's own settings open instead (#221). */}
              {onAppSettings && (
                <button type="button" className="str-tab" onClick={onAppSettings}>
                  {m.more}
                </button>
              )}
            </div>

            {/* (#132): switching, back up, log out */}
            {activeTab === 'account' && (
              <AccountTab
                identitySection={identitySection}
                onBackUp={onBackUp}
                onLogout={onLogout}
                extra={<OpenInTab onOpenTab={onOpenTab} />}
                keepsSignIn
                onLogoutAll={onLogoutAll}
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
                onRelaysChange={onRelaysChange}
                evolustrSection={evolustrSection}
                grants={grants}
                popupPrompts={popupPrompts}
              />
            )}
            {activeTab === 'activity' && (
              <ActivityTab
                origin={origin}
                pubkey={keyInfo.publicKeyHex}
                site={hostOf(origin)}
                grants={grants}
              />
            )}
          </>
        )}
      </div>
    </OpenedByPageContext.Provider>
  );
}
