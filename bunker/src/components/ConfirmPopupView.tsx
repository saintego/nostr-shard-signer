import { type ReactNode, useEffect, useState } from 'react';
import {
  type ConfirmPopupAnswer,
  type ConfirmPopupRequest,
  serveConfirmPopup,
  type ServedRequest,
} from '../lib/confirmPopup';
import { ClickGuardContext } from '../lib/clickGuard';
import { encryptKeyBackup } from '../lib/backup';
import { hexToBytes } from '../lib/hex';
import { ConfirmView } from './ConfirmView';
import { EvolustrPromptView } from './EvolustrPromptView';
import { GroupQuestionView } from './GroupQuestionView';
import { KeyExportView } from './KeyExportView';
import { OwnSiteQuestion } from './OwnSiteQuestion';
import { confirmPopupMessages } from './ConfirmPopupMessages';
import { useMessages } from '../lib/useMessages';

/**
 * The top-level window the signer iframe opens for sensitive prompts in shared
 * mode (src/lib/confirmPopup.ts). No page can frame or style it, so its buttons
 * need no click guard.
 */
/** `idle`: what the signer's tab shows between requests (#90); a popup waits for its one request. */
export function ConfirmPopupView({
  keepOpen = false,
  idle,
}: {
  keepOpen?: boolean;
  idle?: string;
} = {}) {
  const m = useMessages(confirmPopupMessages);
  const [served, setServed] = useState<ServedRequest | null | undefined>(undefined);

  // keepOpen: the signer's tab (#90), which serves one request after another.
  useEffect(
    () =>
      serveConfirmPopup(
        (r) =>
          setServed(
            r && keepOpen
              ? {
                  ...r,
                  answer: (a) => {
                    r.answer(a);
                    setServed(undefined);
                  },
                }
              : r
          ),
        keepOpen
      ),
    [keepOpen]
  );

  let content: ReactNode;
  if (served === null) {
    content = <p className="confirm-summary">{m.openFromSigner}</p>;
  } else if (served === undefined) {
    content = <p className="confirm-summary">{idle ?? m.waiting}</p>;
  } else {
    const { request, answer, event } = served;
    if (request.kind === 'rpc') {
      content = <RpcRequest request={request} answer={answer} />;
    } else if (request.kind === 'own-site') {
      content = <OwnSiteQuestion origin={request.origin} onAnswer={answer} />;
    } else if (request.kind === 'evolustr') {
      content = (
        <EvolustrPromptView
          prompt={request.prompt}
          origin={request.origin}
          onAnswer={(a) => answer(a)}
        />
      );
    } else {
      const privateKey = hexToBytes(request.privateKeyHex);
      content = (
        <KeyExportView
          nsecStr={request.nsecStr}
          npubStr={request.npubStr}
          onEncrypt={(password) => encryptKeyBackup(privateKey, password)}
          onBackedUp={(method) => event({ backedUp: method })}
          onBack={() => answer('done')}
          shared={request.shared}
        />
      );
    }
  }

  return (
    <ClickGuardContext.Provider value={false}>
      <div className="popup-view">{content}</div>
    </ClickGuardContext.Provider>
  );
}

type RpcPopupRequest = Extract<ConfirmPopupRequest, { kind: 'rpc' }>;

/** A request to sign or decrypt: a group's question (#272), or the request itself. */
function RpcRequest({
  request,
  answer,
}: {
  readonly request: RpcPopupRequest;
  readonly answer: (a: ConfirmPopupAnswer) => void;
}) {
  const { target, question } = request;
  if (target && question)
    return (
      <GroupQuestionView
        confirmation={{
          method: request.method,
          params: request.params,
          target,
          question,
          ...(request.stopAsking ? { stopAsking: true } : {}),
        }}
        origin={request.origin}
        onAnswer={(a) => answer(a === 'stop' ? 'stop-asking' : `${a}-group`)}
      />
    );
  return (
    <ConfirmView
      confirmation={{
        method: request.method,
        params: request.params,
        ...(request.remember ? { remember: request.remember } : {}),
        ...(target ? { target } : {}),
        ...(request.reason ? { reason: request.reason } : {}),
        ...(request.stopAsking ? { stopAsking: true } : {}),
      }}
      origin={request.origin}
      {...(request.ownPubkey ? { ownPubkey: request.ownPubkey } : {})}
      onApprove={(always) => answer(always ? 'approve-always' : 'approve')}
      onReject={() => answer('reject')}
      onStopAsking={() => answer('stop-asking')}
      onAllowGroup={() => answer('allow-group')}
    />
  );
}
