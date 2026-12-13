// The widget's own global sign-in steps (#122): "no account uses this sign-in
// yet", and the hand-over to the sign-in window. Rendered in the widget's sheet.

import { createContext, type ReactNode, useContext, useEffect, useRef } from 'react';
import { format } from '../lib/i18n';
import { useMessages } from '../lib/useMessages';
import { providerName } from './AccountQuestionView';
import { GuardedButton } from './GuardedButton';
import { inlineSignInMessages } from './InlineSignInMessages';
import { linkingMessages } from './LinkingMessages';
import './SharedSignInSheet.css';

/** Asks the page for this height (the card's, with its margins), so no empty panel shows (#125). */
export const SheetHeight = createContext<((height: number) => void) | null>(null);

export function Sheet({ children }: { children: ReactNode }) {
  const onHeight = useContext(SheetHeight);
  const ref = useRef<HTMLDivElement>(null);
  useEffect(() => {
    const el = ref.current;
    if (!el || !onHeight) return;
    let last = 0;
    // The content's height, sent only when it changes (the widget's size is
    // animated, and the text rewraps while it grows).
    const report = () => {
      const style = getComputedStyle(el);
      const margins = Number.parseFloat(style.marginTop) + Number.parseFloat(style.marginBottom);
      const height = Math.ceil(el.scrollHeight + margins);
      if (height === last) return;
      last = height;
      onHeight(height);
    };
    const observer = new ResizeObserver(report);
    observer.observe(el);
    return () => observer.disconnect();
  }, [onHeight]);
  return (
    <div ref={ref} className="shared-sheet str-card" role="dialog">
      {children}
    </div>
  );
}

/** No account uses this sign-in yet: create one here, or link it to another in the window. */
export function InlineNoAccount({
  provider,
  wasUnlinked,
  busy,
  onCreate,
  onOther,
  onCancel,
}: {
  provider: string;
  wasUnlinked: boolean;
  busy: boolean;
  onCreate: () => void;
  onOther: () => void;
  onCancel: () => void;
}) {
  const lm = useMessages(linkingMessages);
  const m = useMessages(inlineSignInMessages);
  return (
    <Sheet>
      <h2 className="str-title">
        {format(lm.noneTitle, { provider: providerName(provider, lm) })}
      </h2>
      {wasUnlinked && <p className="str-message str-info">{lm.noneWasUnlinked}</p>}
      {/* Guarded: the widget is on the site's page, which could cover it (#134). */}
      <GuardedButton
        type="button"
        className="str-button str-filled"
        disabled={busy}
        onClick={onCreate}
      >
        {lm.createAccount}
      </GuardedButton>
      <p className="str-hint">{lm.createHint}</p>
      <button type="button" className="str-button str-outlined" disabled={busy} onClick={onOther}>
        {m.madeOther}
      </button>
      <button type="button" className="str-button str-text" disabled={busy} onClick={onCancel}>
        {m.cancel}
      </button>
    </Sheet>
  );
}

/** The window continues from this login; opening it needs this click. */
export function InlineContinue({
  site,
  onContinue,
  onCancel,
}: {
  site: string;
  onContinue: () => void;
  onCancel: () => void;
}) {
  const m = useMessages(inlineSignInMessages);
  return (
    <Sheet>
      <h2 className="str-title">{m.continueTitle}</h2>
      <p className="str-hint">{format(m.continueExplain, { site })}</p>
      <button type="button" className="str-button str-filled" onClick={onContinue}>
        {m.continueButton}
      </button>
      <button type="button" className="str-button str-text" onClick={onCancel}>
        {m.cancel}
      </button>
    </Sheet>
  );
}

/** Wraps a view (the new account's name-and-picture step) in the widget's sheet. */
export const InlineSheet = Sheet;
