import { npubEncode } from 'nostr-tools/nip19';
import { useState } from 'react';
import type { SwitchableIdentity } from '../lib/accountList';
import { format } from '../lib/i18n';
import { useMessages } from '../lib/useMessages';
import { identitySwitcherMessages } from './IdentitySwitcherMessages';
import './IdentitySwitcher.css';
import { PanelButton } from './PanelButton';

interface Props {
  readonly identities: readonly SwitchableIdentity[];
  readonly activeId: string;
  readonly onSwitch: (item: SwitchableIdentity) => void;
  /** Opens the global sign-in popup for the active global account; call from the click. */
  readonly onManage?: () => void;
  /** Starts signing in with another Google/Apple/X account (#307). */
  readonly onAddOAuth?: () => void;
  /** Opens the page's NIP-07 extension or NIP-46 bunker (#307). */
  readonly onAddExternal?: () => void;
  readonly nostrSigner?: 'bunker' | 'extension' | null;
}

const short = (pubkey: string) => {
  const npub = npubEncode(pubkey);
  return `${npub.slice(0, 12)}…${npub.slice(-6)}`;
};

/**
 * The identities and accounts on this site (#73 D14, #84, #307): switch between
 * them in the widget; adding another login or managing derived identities starts
 * from the buttons below.
 */
export function IdentitySwitcher({
  identities,
  activeId,
  onSwitch,
  onManage,
  onAddOAuth,
  onAddExternal,
  nostrSigner,
}: Props) {
  const m = useMessages(identitySwitcherMessages);
  const [choosingAdd, setChoosingAdd] = useState(false);
  const canAdd = Boolean(onAddOAuth || onAddExternal);

  const handleAddClick = () => {
    if (onAddOAuth && onAddExternal) {
      setChoosingAdd(true);
      return;
    }
    if (onAddOAuth) onAddOAuth();
    else if (onAddExternal) onAddExternal();
  };

  return (
    <section className="identity-switcher" aria-label={m.title}>
      <h3 className="str-label">{m.title}</h3>
      <ul className="identity-list">
        {identities.map((i, n) => {
          const title =
            i.source === 'external'
              ? m.externalLabel
              : (i.label ?? format(m.unnamed, { n: String(n + 1) }));
          return (
            <li key={i.id} className="str-list-item identity-item">
              <span className="identity-name">
                {title}
                <span className="str-hint identity-npub">{short(i.pubkey)}</span>
              </span>
              {i.id === activeId ? (
                <span className="str-badge str-primary">{m.active}</span>
              ) : (
                <PanelButton
                  type="button"
                  className="str-button str-outlined str-small"
                  onClick={() => onSwitch(i)}
                >
                  {m.use}
                </PanelButton>
              )}
            </li>
          );
        })}
      </ul>
      {identities.length > 1 && <p className="str-hint">{m.linkable}</p>}
      {onManage && (
        <>
          <button type="button" className="str-button str-tonal" onClick={onManage}>
            {m.manage}
          </button>
          <p className="str-hint">{m.manageHint}</p>
        </>
      )}
      {canAdd && !choosingAdd && (
        <>
          <button type="button" className="str-button str-outlined" onClick={handleAddClick}>
            {m.addAccount}
          </button>
          <p className="str-hint">{m.addAccountHint}</p>
        </>
      )}
      {choosingAdd && (
        <div className="identity-add-choices">
          {onAddOAuth && (
            <button
              type="button"
              className="str-button str-tonal"
              onClick={() => {
                setChoosingAdd(false);
                onAddOAuth();
              }}
            >
              {m.addOAuth}
            </button>
          )}
          {onAddExternal && (
            <button
              type="button"
              className="str-button str-outlined"
              onClick={() => {
                setChoosingAdd(false);
                onAddExternal();
              }}
            >
              {nostrSigner === 'extension' ? m.addExtension : m.addBunker}
            </button>
          )}
          <button
            type="button"
            className="str-button str-text str-small"
            onClick={() => setChoosingAdd(false)}
          >
            {m.cancel}
          </button>
        </div>
      )}
    </section>
  );
}
