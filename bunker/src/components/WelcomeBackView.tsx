import { npubEncode } from 'nostr-tools/nip19';
import { useState } from 'react';
import type { BackupMethod } from '../lib/backup';
import type { GlobalAccount, NewProfile } from '../lib/globalAccount';
import type { ListedIdentity } from '../lib/globalListModel';
import { format } from '../lib/i18n';
import type { Choice } from '../lib/popupLogin';
import { useMessages } from '../lib/useMessages';
import { BackupView } from './BackupView';
import { IdentitySites } from './IdentitySites';
import { identitySitesMessages } from './IdentitySitesMessages';
import { LinkedSignIns } from './LinkedSignIns';
import { LinkNotices } from './LinkNotices';
import { welcomeBackMessages } from './WelcomeBackMessages';
import './WelcomeBack.css';

type Mode = 'choose' | 'create' | 'manage' | 'backup';

interface Props {
  readonly site: string;
  readonly account: GlobalAccount;
  /** The sign-in account's name and picture, offered for new identities (D15). */
  readonly signInProfile: NewProfile | null;
  /** The user picked `pubkey` (now paired); or no identity is left ('none'). */
  readonly onFinish: (pubkey: string | 'none') => void;
  readonly onError: (message: string) => void;
  /** Where to start: the list, or Backup (the widget's "Back up now"). */
  readonly initialMode?: 'choose' | 'backup' | 'manage';
  /** `<signer origin>/restore/`, shown with the master key. */
  readonly restoreAddress: string;
  /** The user saved a backup (#87). */
  readonly onBackedUp: (method: BackupMethod) => void;
  /** Linking (D25, #98): another provider's sign-in, from the click; then the popup asks to link it. */
  readonly onLinkProvider: (choice: Choice) => void;
  /** Web3Auth's panel (['panel']) or the signer's provider buttons (#113). */
  readonly choices: readonly Choice[];
  readonly onUnlink: (pointerPubkey: string) => Promise<void>;
  /** Signed in through a link: who created the account (D25). */
  readonly createdWith?: { readonly provider: string; readonly masked: string } | null;
  /** The identity the site uses now: kept when Manage's Done applies the changes (#192). */
  readonly activePubkey?: string;
}

const hostOf = (origin: string | null) => {
  try {
    return origin ? new URL(origin).host : '';
  } catch {
    return origin ?? '';
  }
};

const shortNpub = (pubkey: string) => {
  const npub = npubEncode(pubkey);
  return `${npub.slice(0, 12)}…${npub.slice(-6)}`;
};

/**
 * "Welcome back" in the global sign-in popup (#73 D8, D14, D15; #84): the
 * account's identities, where each was created and is used; pair one with the
 * site, create one, or unpair. The popup is top-level, so no click guard.
 */
export function WelcomeBackView({
  site,
  account,
  signInProfile,
  onFinish,
  onError,
  initialMode = 'choose',
  activePubkey,
  restoreAddress,
  onBackedUp,
  onLinkProvider,
  choices,
  onUnlink,
  createdWith = null,
}: Props) {
  const m = useMessages(welcomeBackMessages);
  const [mode, setMode] = useState<Mode>(initialMode);
  /** The identity whose sites are shown (#303), over the current view. */
  const [sitesOf, setSitesOf] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [, refresh] = useState(0);
  const host = hostOf(site);

  const run = async (step: () => Promise<void>) => {
    setBusy(true);
    try {
      await step();
    } catch (e) {
      onError((e as Error)?.message ?? String(e));
    } finally {
      setBusy(false);
      refresh((n) => n + 1);
    }
  };

  /** Opened for "Add or manage identities": the changes reach the site, the window closes (#192). */
  const backToSite = () => {
    const paired = account.paired;
    const keep = paired.find((i) => i.pubkey === activePubkey) ?? paired[0];
    onFinish(keep?.pubkey ?? 'none');
  };

  const nameOf = (i: ListedIdentity, n: number) =>
    i.label ?? format(m.unnamed, { n: String((i.index ?? n) + 1) });
  const isPaired = (i: ListedIdentity) => account.paired.some((p) => p.pubkey === i.pubkey);

  if (mode === 'backup')
    return (
      <BackupView
        account={account}
        restoreAddress={restoreAddress}
        onDone={(method) => {
          onBackedUp(method);
          setMode('choose');
        }}
        onCancel={() => setMode('choose')}
      />
    );

  const shown = account.list.find((i) => i.pubkey === sitesOf);
  if (shown)
    return (
      <IdentitySites
        identity={shown}
        name={nameOf(shown, account.list.indexOf(shown))}
        site={site}
        busy={busy}
        onRemove={(s) => void run(() => account.removeSite(shown.pubkey, s))}
        onBack={() => setSitesOf(null)}
      />
    );
  /** "Sites" under an identity (#303). */
  const sitesButton = (i: ListedIdentity) => (
    <SitesButton identity={i} busy={busy} onClick={() => setSitesOf(i.pubkey)} />
  );

  if (mode === 'create')
    return (
      <CreateIdentity
        host={host}
        signInProfile={signInProfile}
        busy={busy}
        onBack={() => setMode(initialMode === 'manage' ? 'manage' : 'choose')}
        onCreate={(label, profile) =>
          run(async () => onFinish((await account.create(label, profile)).pubkey))
        }
      />
    );

  if (mode === 'manage') {
    const paired = account.paired;
    // The account's other identities, to pair here without going back (#189).
    const others = account.list.filter((i) => !paired.some((p) => p.pubkey === i.pubkey));
    return (
      <section className="welcome-back">
        <h2 className="str-title">{format(m.manageTitle, { site: host })}</h2>
        <ul className="welcome-list">
          {paired.map((i, n) => (
            <li key={i.pubkey} className="str-list-item welcome-item">
              <IdentityText identity={i} name={nameOf(i, n)} />
              {sitesButton(i)}
              <button
                type="button"
                className="str-button str-outlined str-danger"
                disabled={busy}
                onClick={() => void run(() => account.unpair(i.pubkey))}
              >
                {format(m.unpair, { site: host })}
              </button>
            </li>
          ))}
        </ul>
        <p className="str-hint">
          {format(paired.length ? m.unpairHint : m.noneLeft, { site: host })}
        </p>
        {initialMode === 'manage' && (
          <p className="str-hint">{format(m.applyHint, { site: host })}</p>
        )}
        {others.length > 0 && (
          <>
            <h3 className="str-label">{m.others}</h3>
            <ul className="welcome-list">
              {others.map((i) => (
                <li key={i.pubkey} className="str-list-item welcome-item">
                  <IdentityText identity={i} name={nameOf(i, account.list.indexOf(i))} />
                  {sitesButton(i)}
                  <button
                    type="button"
                    className="str-button str-outlined"
                    disabled={busy}
                    onClick={() => void run(() => account.pair(i.pubkey))}
                  >
                    {format(m.pairWith, { site: host })}
                  </button>
                </li>
              ))}
            </ul>
          </>
        )}
        <button
          type="button"
          className="str-button str-outlined"
          disabled={busy}
          onClick={() => setMode('create')}
        >
          {m.create}
        </button>
        <button
          type="button"
          className="str-button str-filled"
          disabled={busy}
          onClick={() => {
            // Back to the main page (#225): Back up, Create, and, when opened for
            // "Add or manage identities", "Back to {site}" applies the changes.
            if (!paired.length && initialMode !== 'manage') return onFinish('none');
            setMode('choose');
          }}
        >
          {m.done}
        </button>
        <LinkedSignIns
          account={account}
          busy={busy}
          onLink={onLinkProvider}
          choices={choices}
          onUnlink={(pointer) => void run(() => onUnlink(pointer))}
        />
      </section>
    );
  }

  return (
    <section className="welcome-back">
      <h2 className="str-title">{m.title}</h2>
      <p>{format(m.choose, { site: host })}</p>
      {account.listRestored && (
        <p className="str-message str-info">
          {format(m.listRestored, { restore: restoreAddress })}
        </p>
      )}
      {account.complete && account.listMissing && (
        <p className="str-message str-warning">
          {format(m.listMissing, { restore: restoreAddress })}
        </p>
      )}
      {!account.complete && <p className="str-message str-warning">{m.incomplete}</p>}
      <LinkNotices account={account} createdWith={createdWith} />
      {account.markerStatus === 'not-yours' && (
        <p className="str-message str-warning">{m.noteNotYours}</p>
      )}
      {account.markerStatus === 'unpaired' && (
        <p className="str-message str-info">{format(m.noteUnpaired, { site: host })}</p>
      )}
      <ul className="welcome-list">
        {account.list.map((i, n) => (
          <li key={i.pubkey} className="str-list-item welcome-item">
            <IdentityText identity={i} name={nameOf(i, n)} />
            {sitesButton(i)}
            <button
              type="button"
              className={`str-button ${isPaired(i) ? 'str-filled' : 'str-outlined'}`}
              disabled={busy}
              onClick={() =>
                void run(async () => {
                  if (!isPaired(i)) await account.pair(i.pubkey);
                  onFinish(i.pubkey);
                })
              }
            >
              {format(isPaired(i) ? m.use : m.pairAndUse, { site: host })}
            </button>
          </li>
        ))}
      </ul>
      <div className="welcome-actions">
        {initialMode === 'manage' && (
          <button
            type="button"
            className="str-button str-filled"
            disabled={busy}
            onClick={backToSite}
          >
            {format(m.backToSite, { site: host })}
          </button>
        )}
        <button
          type="button"
          className="str-button str-tonal"
          disabled={busy}
          onClick={() => setMode('create')}
        >
          {m.create}
        </button>
        <button
          type="button"
          className="str-button str-text"
          disabled={busy}
          onClick={() => setMode('backup')}
        >
          {m.backUp}
        </button>
        {account.paired.length > 0 && (
          <button
            type="button"
            className="str-button str-text"
            disabled={busy}
            onClick={() => setMode('manage')}
          >
            {m.manage}
          </button>
        )}
      </div>
    </section>
  );
}

interface SitesButtonProps {
  readonly identity: ListedIdentity;
  readonly busy: boolean;
  readonly onClick: () => void;
}

function SitesButton({ identity, busy, onClick }: SitesButtonProps) {
  const m = useMessages(identitySitesMessages);
  if (identity.sites.length === 0) return null;
  return (
    <button
      type="button"
      className="str-button str-text str-small welcome-sites"
      disabled={busy}
      onClick={onClick}
    >
      {m.open}
    </button>
  );
}

function IdentityText({ identity, name }: { identity: ListedIdentity; name: string }) {
  const m = useMessages(welcomeBackMessages);
  const sites = identity.sites.map(hostOf).join(', ');
  return (
    <span className="welcome-identity">
      <strong>{name}</strong>
      <span className="str-hint welcome-npub">{shortNpub(identity.pubkey)}</span>
      {identity.createdOn && (
        <span className="str-hint">
          {format(m.createdOn, { site: hostOf(identity.createdOn) })}
        </span>
      )}
      <span className="str-hint">{sites ? format(m.pairedWith, { sites }) : m.notPaired}</span>
      {identity.usedElsewhere && <span className="str-hint str-warning">{m.usedElsewhere}</span>}
    </span>
  );
}

interface CreateProps {
  readonly host: string;
  readonly signInProfile: NewProfile | null;
  readonly busy: boolean;
  readonly onBack: () => void;
  readonly onCreate: (label: string | null, profile?: NewProfile) => void;
}

/** "Create a new identity" (D12, D15): the Google name and picture only if asked (default no). */
function CreateIdentity({ signInProfile, busy, onBack, onCreate }: CreateProps) {
  const m = useMessages(welcomeBackMessages);
  const [label, setLabel] = useState('');
  const [useProfile, setUseProfile] = useState(false);
  return (
    <section className="welcome-back">
      <h2 className="str-title">{m.createTitle}</h2>
      <p className="str-hint">{m.createExplain}</p>
      <label className="str-field">
        <span className="str-label">{m.labelField}</span>
        <input
          className="str-input"
          value={label}
          maxLength={100}
          onChange={(e) => setLabel(e.target.value)}
        />
      </label>
      {signInProfile && (signInProfile.name || signInProfile.picture) && (
        <label className="str-checkbox welcome-profile">
          <input
            type="checkbox"
            checked={useProfile}
            onChange={(e) => setUseProfile(e.target.checked)}
          />
          <span>
            {m.useGoogleProfile}
            <span className="str-hint">{m.useGoogleProfileHint}</span>
          </span>
        </label>
      )}
      <div className="welcome-actions">
        <button
          type="button"
          className="str-button str-filled"
          disabled={busy}
          onClick={() =>
            onCreate(label.trim() || null, useProfile && signInProfile ? signInProfile : undefined)
          }
        >
          {m.createConfirm}
        </button>
        <button type="button" className="str-button str-text" disabled={busy} onClick={onBack}>
          {m.back}
        </button>
      </div>
    </section>
  );
}
