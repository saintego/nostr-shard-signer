import { useMessages } from '../lib/useMessages';
import { passkeyPopupMessages } from './PasskeyPopupMessages';
import { type ReactNode, useEffect, useState } from 'react';
import { servePasskeyPopup, type PopupRequest } from '../lib/passkeyPopup';

/**
 * The popup the signer iframe opens on its own origin when the browser doesn't
 * allow passkeys inside the iframe (src/lib/passkeyPopup.ts).
 */
export function PasskeyPopupView() {
  const m = useMessages(passkeyPopupMessages);
  const [request, setRequest] = useState<PopupRequest | null | undefined>(undefined);
  const [busy, setBusy] = useState(false);

  useEffect(() => servePasskeyPopup(setRequest), []);

  let content: ReactNode;
  if (request === null) {
    content = <p className="confirm-summary">{m.openFromSigner}</p>;
  } else if (request === undefined) {
    content = <p className="confirm-summary">{m.waiting}</p>;
  } else {
    const create = request.op === 'create';
    content = (
      <>
        <h3>{create ? m.createTitle : m.useTitle}</h3>
        <p className="confirm-summary">{create ? m.createExplain : m.useExplain}</p>
        <div className="confirm-actions">
          <button type="button" className="action-btn btn-secondary" onClick={() => window.close()}>
            {m.cancel}
          </button>
          <button
            type="button"
            className="action-btn btn-primary"
            disabled={busy}
            onClick={() => {
              setBusy(true);
              void request.perform();
            }}
          >
            {m.continue}
          </button>
        </div>
      </>
    );
  }

  return (
    <div id="view-confirm" className="view active popup-view">
      {content}
    </div>
  );
}
