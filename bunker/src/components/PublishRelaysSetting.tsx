import { useState } from 'react';
import { format } from '../lib/i18n';
import { useMessages } from '../lib/useMessages';
import { profileModalMessages } from './ProfileModalMessages';

interface Props {
  relays: string[];
  onChange: (relays: string[]) => void;
}

/** Settings: the relays the profile is published to. */
export function PublishRelaysSetting({ relays, onChange }: Props) {
  const m = useMessages(profileModalMessages);
  const [relayInput, setRelayInput] = useState('');

  const addRelay = () => {
    const url = relayInput.trim();
    if (!url || relays.includes(url)) return;
    onChange([...relays, url]);
    setRelayInput('');
  };

  const removeRelay = (relay: string) => {
    onChange(relays.filter((r) => r !== relay));
  };

  return (
    <section className="settings-section">
      <h4>{m.relaysTitle}</h4>
      <p className="str-hint">{m.relaysHint}</p>
      {relays.map((r) => (
        <div key={r} className="relay-row">
          <span className="relay-url">{r}</span>
          <button
            type="button"
            className="str-icon-button"
            onClick={() => removeRelay(r)}
            aria-label={format(m.removeRelay, { relay: r })}
          >
            ✕
          </button>
        </div>
      ))}
      <div className="relay-add-row">
        <input
          className="str-input"
          type="url"
          value={relayInput}
          onChange={(e) => setRelayInput(e.target.value)}
          onKeyDown={(e) => e.key === 'Enter' && addRelay()}
          placeholder="wss://relay.example.com"
        />
        <button type="button" className="str-button str-outlined" onClick={addRelay}>
          {m.add}
        </button>
      </div>
    </section>
  );
}
