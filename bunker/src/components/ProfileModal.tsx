import { useMessages } from '../lib/useMessages';
import { profileModalMessages } from './ProfileModalMessages';
import { useState, useRef, useEffect } from 'react';
import type { ReactNode } from 'react';
import type { UserProfile, KeyInfo } from '../types';
import { KIND_GROUPS } from '../lib/approval';
import { approvalMessages } from '../lib/approvalMessages';
import { ChatAccessSetting } from './ChatAccessSetting';
import { SUPPORT_URL } from '../lib/shared';
import { TrustSetting } from './TrustSetting';
import { AccountTab } from './AccountTab';
import { PublishRelaysSetting } from './PublishRelaysSetting';
import { BoldText } from './BoldText';
import { format } from '../lib/i18n';

type TabId = 'account' | 'profile' | 'keys' | 'settings';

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
  const kindText = useMessages(approvalMessages);
  const [activeTab, setActiveTab] = useState<TabId>('account');

  // --- Profile tab state ---
  const [name, setName] = useState(profile.name ?? '');
  const [picture, setPicture] = useState(profile.picture ?? '');
  const [about, setAbout] = useState(profile.about ?? '');
  const [lud16, setLud16] = useState(profile.lud16 ?? '');
  // The profile arrives from the relays after the panel opens, or changes
  // with the identity: fill the form then, unless the user started editing.
  const edited = useRef(false);
  useEffect(() => {
    if (edited.current) return;
    setName(profile.name ?? '');
    setPicture(profile.picture ?? '');
    setAbout(profile.about ?? '');
    setLud16(profile.lud16 ?? '');
  }, [profile]);
  const edit = (set: (v: string) => void) => (v: string) => {
    edited.current = true;
    set(v);
  };
  const [saving, setSaving] = useState(false);
  const [saveMsg, setSaveMsg] = useState('');
  const saveMsgTimer = useRef<ReturnType<typeof setTimeout> | null>(null);

  // Clear pending timer on unmount to prevent state update on unmounted component
  useEffect(() => {
    return () => {
      if (saveMsgTimer.current !== null) clearTimeout(saveMsgTimer.current);
    };
  }, []);

  const handleSaveProfile = async () => {
    setSaving(true);
    setSaveMsg('');
    if (saveMsgTimer.current !== null) clearTimeout(saveMsgTimer.current);
    try {
      await onSaveProfile({ name, picture, about, lud16 });
      setSaveMsg(m.saved);
    } catch (e) {
      setSaveMsg(format(m.saveFailed, { reason: (e as Error).message }));
    } finally {
      setSaving(false);
      saveMsgTimer.current = setTimeout(() => setSaveMsg(''), 2500);
    }
  };

  // --- Keys tab state ---
  const [nsecVisible, setNsecVisible] = useState(false);
  const [npubCopied, setNpubCopied] = useState(false);
  const [nsecCopied, setNsecCopied] = useState(false);

  const copyText = async (text: string, onCopied: (v: boolean) => void) => {
    try {
      await navigator.clipboard.writeText(text);
      onCopied(true);
      setTimeout(() => onCopied(false), 1500);
    } catch (_) {}
  };

  // --- Settings tab ---
  const toggleKinds = (kinds: number[], on: boolean) => {
    const next = new Set(autoApproveKinds);
    for (const k of kinds) on ? next.add(k) : next.delete(k);
    onAutoApproveChange(next);
  };

  let site = origin;
  try {
    site = new URL(origin).host;
  } catch (_) {}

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

      {/* ── WNJ profile mode: read-only view, no signing capabilities ── */}
      {isWnjMode ? (
        <div className="tab-content">
          <p className="np-hint wnj-via">{m.viaExtension}</p>
          <div className="np-field">
            <span className="np-label">{m.npub}</span>
            <div className="key-row">
              <code className="key-display">{keyInfo.npubStr}</code>
              <button
                type="button"
                className="np-icon-button"
                onClick={() => copyText(keyInfo.npubStr, setNpubCopied)}
                aria-label={m.copyNpub}
              >
                {npubCopied ? '✓' : '⧉'}
              </button>
            </div>
          </div>
          {profile.name && (
            <div className="np-field">
              <label className="np-label" htmlFor="wnj-name">
                {m.displayName}
              </label>
              <input className="np-input" id="wnj-name" type="text" value={profile.name} disabled />
            </div>
          )}
          {profile.about && (
            <div className="np-field">
              <label className="np-label" htmlFor="wnj-about">
                {m.about}
              </label>
              <textarea
                className="np-input"
                id="wnj-about"
                rows={3}
                value={profile.about}
                disabled
              />
            </div>
          )}
          {profile.lud16 && (
            <div className="np-field">
              <label className="np-label" htmlFor="wnj-lud16">
                {m.lightning}
              </label>
              <input
                className="np-input"
                id="wnj-lud16"
                type="email"
                value={profile.lud16}
                disabled
              />
            </div>
          )}
          <p className="np-hint">{m.signedElsewhere}</p>
          {evolustrSection}
          <OpenInTab onOpenTab={onOpenTab} />
          <div className="modal-actions">
            <button type="button" className="np-button np-outlined np-danger" onClick={onLogout}>
              {m.logOut}
            </button>
          </div>
        </div>
      ) : (
        <>
          <div className="np-tabs tab-bar" role="tablist">
            {(['account', 'profile', 'keys', 'settings'] as TabId[]).map((tab) => (
              <button
                key={tab}
                type="button"
                role="tab"
                aria-selected={activeTab === tab}
                className="np-tab"
                onClick={() => setActiveTab(tab)}
              >
                {
                  {
                    account: m.tabAccount,
                    profile: m.tabProfile,
                    keys: m.tabKeys,
                    settings: m.tabSettings,
                  }[tab]
                }
              </button>
            ))}
          </div>

          {/* ── Account tab (#132): switching, back up, log out ── */}
          {activeTab === 'account' && (
            <AccountTab
              identitySection={identitySection}
              onBackUp={onBackUp}
              onLogout={onLogout}
              extra={<OpenInTab onOpenTab={onOpenTab} />}
              keepsSignIn
            />
          )}

          {/* ── Profile tab ── */}
          {activeTab === 'profile' && (
            <div className="tab-content">
              {profileLoading && <p className="np-loading">{m.loadingProfile}</p>}
              <div className="np-field">
                <label className="np-label" htmlFor="pm-name">
                  {m.displayName}
                </label>
                <input
                  className="np-input"
                  id="pm-name"
                  type="text"
                  value={name}
                  onChange={(e) => edit(setName)(e.target.value)}
                  placeholder="Satoshi"
                />
              </div>
              <div className="np-field">
                <label className="np-label" htmlFor="pm-picture">
                  {m.avatarUrl}
                </label>
                <input
                  className="np-input"
                  id="pm-picture"
                  type="url"
                  value={picture}
                  onChange={(e) => edit(setPicture)(e.target.value)}
                  placeholder="https://…"
                />
              </div>
              <div className="np-field">
                <label className="np-label" htmlFor="pm-about">
                  {m.about}
                </label>
                <textarea
                  className="np-input"
                  id="pm-about"
                  rows={2}
                  value={about}
                  onChange={(e) => edit(setAbout)(e.target.value)}
                  placeholder={m.aboutExample}
                />
              </div>
              <div className="np-field">
                <label className="np-label" htmlFor="pm-lud16">
                  {m.lightning}
                </label>
                <input
                  className="np-input"
                  id="pm-lud16"
                  type="email"
                  value={lud16}
                  onChange={(e) => edit(setLud16)(e.target.value)}
                  placeholder="user@wallet.example"
                />
              </div>
              <div className="modal-actions">
                {saveMsg && <span className="save-msg">{saveMsg}</span>}
                <button
                  type="button"
                  className="np-button np-filled"
                  onClick={handleSaveProfile}
                  disabled={saving || profileLoading}
                >
                  {saving ? m.saving : m.save}
                </button>
              </div>
            </div>
          )}

          {/* ── Keys tab ── */}
          {activeTab === 'keys' && (
            <div className="tab-content">
              <div className="np-message np-warning">
                ⚠️&ensp;
                <BoldText text={shared ? m.keyWarningShared : m.keyWarningApp} />
              </div>
              {shared && (
                <p className="np-hint">
                  {m.sharedKey}
                  {SUPPORT_URL && (
                    <>
                      {' '}
                      <a href={SUPPORT_URL} target="_blank" rel="noopener noreferrer">
                        {m.support}
                      </a>
                    </>
                  )}
                </p>
              )}
              <div className="np-field">
                <span className="np-label">{m.npub}</span>
                <div className="key-row">
                  <code className="key-display">{keyInfo.npubStr}</code>
                  <button
                    type="button"
                    className="np-icon-button"
                    onClick={() => copyText(keyInfo.npubStr, setNpubCopied)}
                    aria-label={m.copyNpub}
                  >
                    {npubCopied ? '✓' : '⧉'}
                  </button>
                </div>
              </div>

              {keyInWindow ? (
                <p className="np-hint">{m.keyInWindow}</p>
              ) : (
                <div className="np-field">
                  <span className="np-label">{m.nsec}</span>
                  <div className="key-row">
                    <code className="key-display">
                      {nsecVisible ? keyInfo.nsecStr : '•'.repeat(32)}
                    </code>
                    <button
                      type="button"
                      className="np-icon-button"
                      onClick={() => setNsecVisible((v) => !v)}
                      aria-label={nsecVisible ? m.hide : m.reveal}
                    >
                      {nsecVisible ? '🙈' : '👁️'}
                    </button>
                    {nsecVisible && (
                      <button
                        type="button"
                        className="np-icon-button"
                        onClick={() => copyText(keyInfo.nsecStr, setNsecCopied)}
                        aria-label={m.copyNsec}
                      >
                        {nsecCopied ? '✓' : '⧉'}
                      </button>
                    )}
                  </div>
                </div>
              )}

              <div className="modal-actions">
                <button type="button" className="np-button np-outlined" onClick={onExportKey}>
                  {m.exportKey}
                </button>
              </div>
            </div>
          )}

          {/* ── Settings tab ── */}
          {activeTab === 'settings' && (
            <div className="tab-content">
              <section className="settings-section">
                <h4>{m.approveTitle}</h4>
                <p className="np-hint">{format(m.approveHint, { site })}</p>
                {KIND_GROUPS.map(({ kinds, label }) => (
                  <label key={kinds.join()} className="np-checkbox">
                    <input
                      type="checkbox"
                      checked={kinds.every((k) => autoApproveKinds.has(k))}
                      onChange={(e) => toggleKinds(kinds, e.target.checked)}
                    />
                    {kindText[label]}
                  </label>
                ))}
              </section>

              <TrustSetting key={keyInfo.publicKeyHex} pubkey={keyInfo.publicKeyHex} site={site} />
              <ChatAccessSetting
                key={`chat-${keyInfo.publicKeyHex}`}
                origin={origin}
                pubkey={keyInfo.publicKeyHex}
                site={site}
              />

              <PublishRelaysSetting relays={publishRelays} onChange={onRelaysChange} />

              {evolustrSection}
            </div>
          )}
        </>
      )}
    </div>
  );
}

/** "Open in a new tab" (#90, #73 D24): an opt-in tool for careful users. */
function OpenInTab({ onOpenTab }: { onOpenTab?: () => void }) {
  const m = useMessages(profileModalMessages);
  if (!onOpenTab) return null;
  return (
    <p className="np-hint">
      {m.openInTabHint}{' '}
      <button type="button" className="np-button np-text np-small" onClick={onOpenTab}>
        {m.openInTab}
      </button>
    </p>
  );
}
