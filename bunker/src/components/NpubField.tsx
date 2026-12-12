import { useMessages } from '../lib/useMessages';
import { CopyButton } from './CopyButton';
import { profileModalMessages } from './ProfileModalMessages';

/** The user's public key, with a copy button. */
export function NpubField({ npub }: { readonly npub: string }) {
  const m = useMessages(profileModalMessages);
  return (
    <div className="str-field">
      <span className="str-label">{m.npub}</span>
      <div className="key-row">
        <code className="key-display">{npub}</code>
        <CopyButton text={npub} label={m.copyNpub} />
      </div>
    </div>
  );
}
