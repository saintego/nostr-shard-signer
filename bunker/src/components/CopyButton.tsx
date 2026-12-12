import { useState } from 'react';

/** Copies `text`; `label` says what that is. */
export function CopyButton({ text, label }: { readonly text: string; readonly label: string }) {
  const [copied, setCopied] = useState(false);
  const copy = async () => {
    try {
      await navigator.clipboard.writeText(text);
      setCopied(true);
      setTimeout(() => setCopied(false), 1500);
    } catch (_) {}
  };
  return (
    <button type="button" className="str-icon-button" onClick={copy} aria-label={label}>
      {copied ? '✓' : '⧉'}
    </button>
  );
}
