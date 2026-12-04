import { Fragment } from 'react';

/** Message text where `**words**` are bold, so a sentence stays one message to translate. */
export function BoldText({ text }: { text: string }) {
  return text.split('**').map((part, i) =>
    // biome-ignore lint/suspicious/noArrayIndexKey: the parts of one fixed text never move
    i % 2 ? <strong key={i}>{part}</strong> : <Fragment key={i}>{part}</Fragment>
  );
}
