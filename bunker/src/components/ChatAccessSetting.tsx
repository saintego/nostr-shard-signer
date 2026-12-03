import { useState } from 'react';
import { areChatsAllowed, setChatsAllowed } from '../lib/chatAccess';
import { format } from '../lib/i18n';
import { useMessages } from '../lib/useMessages';
import { chatAccessMessages } from './ChatAccessMessages';

interface Props {
  /** The host page. */
  readonly origin: string;
  /** The identity in use on this site. */
  readonly pubkey: string;
  /** The site's host, for the text. */
  readonly site: string;
}

/**
 * Whether this site reads private chats without asking (#252). Only turns it
 * off: allowing happens in the prompt, which a page can't cover (#62).
 */
export function ChatAccessSetting({ origin, pubkey, site }: Props) {
  const m = useMessages(chatAccessMessages);
  const [allowed, setAllowed] = useState(() => areChatsAllowed(origin, pubkey));
  return (
    <section className="settings-section">
      <h4>{m.title}</h4>
      <p className="settings-hint">{format(allowed ? m.allowed : m.ask, { site })}</p>
      {allowed && (
        <button
          type="button"
          className="np-button np-outlined np-small"
          onClick={() => {
            setChatsAllowed(origin, pubkey, false);
            setAllowed(false);
          }}
        >
          {m.revoke}
        </button>
      )}
    </section>
  );
}
