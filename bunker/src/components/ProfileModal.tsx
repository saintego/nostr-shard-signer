import { useMessages } from '../lib/useMessages';
import { profileModalMessages } from './ProfileModalMessages';
import { useState, useRef, useEffect } from 'react';
import type { ReactNode } from 'react';
import type { UserProfile, KeyInfo } from '../types';
import { KIND_GROUPS } from '../lib/approval';
import { ChatAccessSetting } from './ChatAccessSetting';
import { SUPPORT_URL } from '../lib/shared';
import { TrustSetting } from './TrustSetting';
import { AccountTab } from './AccountTab';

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
            setSaveMsg('Saved ✓');
        } catch (e) {
            setSaveMsg(`Error: ${(e as Error).message}`);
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
        } catch (_) { }
    };

    // --- Settings tab state ---
    const [relayInput, setRelayInput] = useState('');

    const toggleKinds = (kinds: number[], on: boolean) => {
        const next = new Set(autoApproveKinds);
        for (const k of kinds) on ? next.add(k) : next.delete(k);
        onAutoApproveChange(next);
    };

    let site = origin;
    try { site = new URL(origin).host; } catch (_) { }

    const addRelay = () => {
        const url = relayInput.trim();
        if (!url || publishRelays.includes(url)) return;
        onRelaysChange([...publishRelays, url]);
        setRelayInput('');
    };

    const removeRelay = (relay: string) => {
        onRelaysChange(publishRelays.filter(r => r !== relay));
    };

    return (
        <div id="view-profile" className="view active modal-view">
            <div className="modal-header">
                <h3>My Nostr Identity</h3>
                <button className="close-btn" onClick={onClose} aria-label="Close">
                    ✕
                </button>
            </div>

            {backupAsk && !isWnjMode && (
                <div className="backup-banner">
                    <p>Back up your Nostr key, so you never lose this account.</p>
                    <div className="backup-banner-actions">
                        <button className="action-btn btn-primary" onClick={onBackUp ?? onExportKey}>
                            Back up now
                        </button>
                        <button className="action-btn btn-secondary" onClick={onBackupLater}>
                            Later
                        </button>
                    </div>
                </div>
            )}

            {/* ── WNJ profile mode: read-only view, no signing capabilities ── */}
            {isWnjMode ? (
                <div className="tab-content">
                    <p className="np-hint wnj-via">{m.viaExtension}</p>
                    <div className="key-section">
                        <label>Public key (npub)</label>
                        <div className="key-row">
                            <code className="key-display">{keyInfo.npubStr}</code>
                            <button
                                className="copy-btn"
                                onClick={() => copyText(keyInfo.npubStr, setNpubCopied)}
                                aria-label="Copy npub"
                            >
                                {npubCopied ? '✓' : '⧉'}
                            </button>
                        </div>
                    </div>
                    {profile.name && (
                        <div className="field-row">
                            <label>Display name</label>
                            <input type="text" value={profile.name} disabled />
                        </div>
                    )}
                    {profile.about && (
                        <div className="field-row">
                            <label>About</label>
                            <textarea rows={3} value={profile.about} disabled />
                        </div>
                    )}
                    {profile.lud16 && (
                        <div className="field-row">
                            <label>Lightning address</label>
                            <input type="email" value={profile.lud16} disabled />
                        </div>
                    )}
                    <p className="settings-hint">
                        Signing is handled by your connected extension or bunker.
                    </p>
                    {evolustrSection}
                    <OpenInTab onOpenTab={onOpenTab} />
                    <div className="modal-actions">
                        <button className="action-btn btn-danger" onClick={onLogout}>
                            Log out
                        </button>
                    </div>
                </div>
            ) : (
                <>
                    <div className="tab-bar" role="tablist">
                        {(['account', 'profile', 'keys', 'settings'] as TabId[]).map(tab => (
                            <button
                                key={tab}
                                type="button"
                                role="tab"
                                aria-selected={activeTab === tab}
                                className={`tab-btn${activeTab === tab ? ' active' : ''}`}
                                onClick={() => setActiveTab(tab)}
                            >
                                {{ account: m.tabAccount, profile: m.tabProfile, keys: m.tabKeys, settings: m.tabSettings }[tab]}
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
                            <div className="field-row">
                                <label htmlFor="pm-name">Display name</label>
                                <input
                                    id="pm-name"
                                    type="text"
                                    value={name}
                                    onChange={e => edit(setName)(e.target.value)}
                                    placeholder="Satoshi"
                                />
                            </div>
                            <div className="field-row">
                                <label htmlFor="pm-picture">Avatar URL</label>
                                <input
                                    id="pm-picture"
                                    type="url"
                                    value={picture}
                                    onChange={e => edit(setPicture)(e.target.value)}
                                    placeholder="https://…"
                                />
                            </div>
                            <div className="field-row">
                                <label htmlFor="pm-about">About</label>
                                <textarea
                                    id="pm-about"
                                    rows={3}
                                    value={about}
                                    onChange={e => edit(setAbout)(e.target.value)}
                                    placeholder="A short bio"
                                />
                            </div>
                            <div className="field-row">
                                <label htmlFor="pm-lud16">Lightning address</label>
                                <input
                                    id="pm-lud16"
                                    type="email"
                                    value={lud16}
                                    onChange={e => edit(setLud16)(e.target.value)}
                                    placeholder="user@wallet.example"
                                />
                            </div>
                            <div className="modal-actions">
                                {saveMsg && <span className="save-msg">{saveMsg}</span>}
                                <button
                                    className="action-btn btn-primary"
                                    onClick={handleSaveProfile}
                                    disabled={saving || profileLoading}
                                >
                                    {saving ? 'Saving…' : 'Save to relays'}
                                </button>
                            </div>
                        </div>
                    )}

                    {/* ── Keys tab ── */}
                    {activeTab === 'keys' && (
                        <div className="tab-content">
                            <div className="export-warning">
                                ⚠️&ensp;Your secret key grants <strong>full control</strong> of your Nostr identity.
                                Copying it doesn't take it away from {shared ? 'the shared sign-in you used' : 'this app'}:
                                whoever runs it can still obtain it.
                            </div>
                            {shared && (
                                <p className="settings-hint">
                                    You signed in through the shared sign-in of Nostr Shard Signer, so this
                                    key is the same on every site that uses it. It is free while donations
                                    cover its costs and may be limited or turned off, so keep a backup.
                                    {SUPPORT_URL && <> <a href={SUPPORT_URL} target="_blank" rel="noopener noreferrer">Support it</a></>}
                                </p>
                            )}
                            <div className="key-section">
                                <label>Public key (npub)</label>
                                <div className="key-row">
                                    <code className="key-display">{keyInfo.npubStr}</code>
                                    <button
                                        className="copy-btn"
                                        onClick={() => copyText(keyInfo.npubStr, setNpubCopied)}
                                        aria-label="Copy npub"
                                    >
                                        {npubCopied ? '✓' : '⧉'}
                                    </button>
                                </div>
                            </div>

                            {keyInWindow ? (
                                <p className="settings-hint">{m.keyInWindow}</p>
                            ) : (
                            <div className="key-section">
                                <label>Secret key (nsec)</label>
                                <div className="key-row">
                                    <code className="key-display">
                                        {nsecVisible ? keyInfo.nsecStr : '•'.repeat(32)}
                                    </code>
                                    <button
                                        className="copy-btn"
                                        onClick={() => setNsecVisible(v => !v)}
                                        aria-label={nsecVisible ? 'Hide' : 'Reveal'}
                                    >
                                        {nsecVisible ? '🙈' : '👁️'}
                                    </button>
                                    {nsecVisible && (
                                        <button
                                            className="copy-btn"
                                            onClick={() => copyText(keyInfo.nsecStr, setNsecCopied)}
                                            aria-label="Copy nsec"
                                        >
                                            {nsecCopied ? '✓' : '⧉'}
                                        </button>
                                    )}
                                </div>
                            </div>
                            )}

                            <div className="modal-actions">
                                <button className="action-btn btn-secondary" onClick={onExportKey}>
                                    Export key
                                </button>
                            </div>
                        </div>
                    )}

                    {/* ── Settings tab ── */}
                    {activeTab === 'settings' && (
                        <div className="tab-content">
                            <section className="settings-section">
                                <h4>Approve without asking</h4>
                                <p className="settings-hint">
                                    {site} can sign these as you without a confirmation prompt.
                                    Uncheck any you want to approve one by one. Profile, follow
                                    and relay list changes, deletions, changes to your app data
                                    keys and reading other private data always ask.
                                </p>
                                {KIND_GROUPS.map(({ kinds, label }) => (
                                    <label key={kinds.join()} className="checkbox-row">
                                        <input
                                            type="checkbox"
                                            checked={kinds.every(k => autoApproveKinds.has(k))}
                                            onChange={e => toggleKinds(kinds, e.target.checked)}
                                        />
                                        {label}
                                    </label>
                                ))}
                            </section>

                            <TrustSetting key={keyInfo.publicKeyHex} pubkey={keyInfo.publicKeyHex} site={site} />
                            <ChatAccessSetting key={`chat-${keyInfo.publicKeyHex}`} origin={origin} pubkey={keyInfo.publicKeyHex} site={site} />

                            <section className="settings-section">
                                <h4>Publish relays</h4>
                                <p className="settings-hint">Used when saving your profile.</p>
                                {publishRelays.map(r => (
                                    <div key={r} className="relay-row">
                                        <span className="relay-url">{r}</span>
                                        <button
                                            className="relay-remove"
                                            onClick={() => removeRelay(r)}
                                            aria-label={`Remove ${r}`}
                                        >
                                            ✕
                                        </button>
                                    </div>
                                ))}
                                <div className="relay-add-row">
                                    <input
                                        type="url"
                                        value={relayInput}
                                        onChange={e => setRelayInput(e.target.value)}
                                        onKeyDown={e => e.key === 'Enter' && addRelay()}
                                        placeholder="wss://relay.example.com"
                                    />
                                    <button className="action-btn btn-secondary" onClick={addRelay}>
                                        Add
                                    </button>
                                </div>
                            </section>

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
        <p className="settings-hint">
            {m.openInTabHint}{' '}
            <button type="button" className="np-button np-text np-small" onClick={onOpenTab}>{m.openInTab}</button>
        </p>
    );
}
