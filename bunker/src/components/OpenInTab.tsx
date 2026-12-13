import { useMessages } from '../lib/useMessages';
import { profileModalMessages } from './ProfileModalMessages';

/** "Open in a new tab" (#90, #73 D24): an opt-in tool for careful users. */
export function OpenInTab({ onOpenTab }: { onOpenTab?: () => void }) {
  const m = useMessages(profileModalMessages);
  if (!onOpenTab) return null;
  return (
    <p className="str-hint">
      {m.openInTabHint}{' '}
      <button type="button" className="str-button str-text str-small" onClick={onOpenTab}>
        {m.openInTab}
      </button>
    </p>
  );
}
