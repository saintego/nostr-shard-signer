import { type FormEvent, useState } from 'react';
import { format } from '../lib/i18n';
import { parseSignerAddress } from '../lib/ownSigner';
import { useMessages } from '../lib/useMessages';
import { InlineSheet } from './InlineSignInViews';
import { ownSignerMessages } from './OwnSignerMessages';
import './OwnSignerView.css';

interface Props {
  /** The site's host, for the explanation. */
  site: string;
  /** This signer's address, refused as "your own". */
  current: string;
  onUse: (address: string) => void;
  onCancel: () => void;
}

/** "Use my own signer" (#72): the address of the user's own copy of this signer. */
export function OwnSignerView({ site, current, onUse, onCancel }: Props) {
  const m = useMessages(ownSignerMessages);
  const [text, setText] = useState('');
  const [error, setError] = useState<string | null>(null);
  const submit = (e: FormEvent) => {
    e.preventDefault();
    const parsed = parseSignerAddress(text, current);
    if (parsed.ok) return onUse(parsed.value);
    setError(
      parsed.error === 'not-https' ? m.notHttps : parsed.error === 'same' ? m.same : m.invalid
    );
  };
  return (
    <InlineSheet>
      {/* noValidate: the browser would refuse an address without https://, which parseSignerAddress adds. */}
      <form className="own-signer" onSubmit={submit} noValidate>
        <h2 className="str-title">{m.title}</h2>
        <p>{format(m.explain, { site })}</p>
        <label className="str-label" htmlFor="own-signer-address">
          {m.label}
        </label>
        <input
          id="own-signer-address"
          className="str-input"
          type="url"
          inputMode="url"
          autoComplete="url"
          spellCheck={false}
          placeholder={m.placeholder}
          value={text}
          onChange={(e) => {
            setText(e.target.value);
            setError(null);
          }}
        />
        {error && (
          <p className="str-message str-error" role="alert">
            {error}
          </p>
        )}
        <p className="str-message str-info">{m.reload}</p>
        <button type="submit" className="str-button str-filled">
          {m.use}
        </button>
        <button type="button" className="str-button str-text" onClick={onCancel}>
          {m.cancel}
        </button>
      </form>
    </InlineSheet>
  );
}
