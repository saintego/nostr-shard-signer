import { useState } from 'react';
import type { ListedIdentity } from '../lib/globalListModel';
import { format } from '../lib/i18n';
import { useMessages } from '../lib/useMessages';
import { identitySitesMessages } from './IdentitySitesMessages';
import './IdentitySites.css';

interface Props {
  readonly identity: ListedIdentity;
  readonly name: string;
  /** The site the window was opened for. */
  readonly site: string;
  readonly busy: boolean;
  readonly onRemove: (site: string) => void;
  readonly onBack: () => void;
}

const hostOf = (origin: string) => {
  try {
    return new URL(origin).host;
  } catch {
    return origin;
  }
};

/**
 * The sites an identity is used on (#303), each removable after a
 * confirmation: a preview that's gone, a site the user left.
 */
export function IdentitySites({ identity, name, site, busy, onRemove, onBack }: Props) {
  const m = useMessages(identitySitesMessages);
  const [confirming, setConfirming] = useState<string | null>(null);
  return (
    <section className="welcome-back">
      <h2 className="str-title">{format(m.title, { name })}</h2>
      <p className="str-hint">{format(m.explain, { name })}</p>
      {identity.sites.length === 0 && <p>{format(m.none, { name })}</p>}
      <ul className="welcome-list">
        {identity.sites.map((s) => (
          <li key={s} className="str-list-item identity-site">
            <span className="identity-site-host">{hostOf(s)}</span>
            <div className="identity-site-row">
              {s === site && <span className="str-chip">{m.here}</span>}
              {s === identity.createdOn && <span className="str-chip">{m.created}</span>}
              {confirming !== s && (
                <button
                  type="button"
                  className="str-button str-outlined str-danger str-small"
                  disabled={busy}
                  onClick={() => setConfirming(s)}
                >
                  {m.remove}
                </button>
              )}
            </div>
            {confirming === s && (
              <div className="str-message str-warning identity-site-ask">
                <p>{format(m.confirm, { site: hostOf(s), name })}</p>
                <div className="identity-site-confirm">
                  <button
                    type="button"
                    className="str-button str-outlined"
                    disabled={busy}
                    onClick={() => setConfirming(null)}
                  >
                    {m.cancel}
                  </button>
                  <button
                    type="button"
                    className="str-button str-filled str-danger"
                    disabled={busy}
                    onClick={() => {
                      setConfirming(null);
                      onRemove(s);
                    }}
                  >
                    {m.remove}
                  </button>
                </div>
              </div>
            )}
          </li>
        ))}
      </ul>
      <button type="button" className="str-button str-filled" disabled={busy} onClick={onBack}>
        {m.back}
      </button>
    </section>
  );
}
