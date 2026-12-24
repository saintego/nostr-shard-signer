import { useState } from 'react';
import { GuardedButton } from './GuardedButton';

interface Props {
  readonly text: string;
  /** What `text` is. */
  readonly label: string;
  /** A secret: the click must be the user's (#323), or the page could have it pasted into its own field. */
  readonly guarded?: boolean;
}

/** Copies `text`; `label` says what that is. */
export function CopyButton({ text, label, guarded = false }: Props) {
  const [copied, setCopied] = useState(false);
  const copy = async () => {
    try {
      await navigator.clipboard.writeText(text);
      setCopied(true);
      setTimeout(() => setCopied(false), 1500);
    } catch (_) {}
  };
  const Button = guarded ? GuardedButton : 'button';
  return (
    <Button type="button" className="str-icon-button" onClick={copy} aria-label={label}>
      {copied ? '✓' : '⧉'}
    </Button>
  );
}
