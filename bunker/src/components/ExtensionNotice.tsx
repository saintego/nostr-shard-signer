import { format } from '../lib/i18n';
import { useMessages } from '../lib/useMessages';
import { extensionNoticeMessages } from './ExtensionNoticeMessages';
import './ExtensionNotice.css';

interface Props {
  /** The site's host, for the explanation. */
  readonly site: string;
  readonly onWait: () => void;
  readonly onSignInAnotherWay: () => void;
}

/** The browser extension that signs for this site hasn't answered for a while (#327). */
export function ExtensionNotice({ site, onWait, onSignInAnotherWay }: Props) {
  const m = useMessages(extensionNoticeMessages);
  return (
    <div id="extension-notice" role="alert">
      <h2 className="str-title">{m.title}</h2>
      <p>{format(m.explain, { site })}</p>
      <p className="str-hint">{m.another}</p>
      <button type="button" className="str-button str-filled" onClick={onWait}>
        {m.wait}
      </button>
      <button type="button" className="str-button str-outlined" onClick={onSignInAnotherWay}>
        {m.signInAnotherWay}
      </button>
    </div>
  );
}
