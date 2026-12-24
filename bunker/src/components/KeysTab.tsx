import { SUPPORT_URL } from '../lib/shared';
import { useMessages } from '../lib/useMessages';
import type { KeyInfo } from '../types';
import { BoldText } from './BoldText';
import { CopyButton } from './CopyButton';
import { NpubField } from './NpubField';
import { profileModalMessages } from './ProfileModalMessages';
import { GuardedButton } from './GuardedButton';

interface Props {
  readonly keyInfo: KeyInfo;
  /** Signed in through the shared project (src/lib/shared.ts), not the app's own. */
  readonly shared: boolean;
  /** The secret key is shown only in the signer's window (#62, #130), not here. */
  readonly keyInWindow: boolean;
  readonly nsecVisible: boolean;
  readonly onNsecVisible: (visible: boolean) => void;
  readonly onExportKey: () => void;
}

/** The profile panel's keys: the npub, the nsec behind a button, and exporting it. */
export function KeysTab({
  keyInfo,
  shared,
  keyInWindow,
  nsecVisible,
  onNsecVisible,
  onExportKey,
}: Props) {
  const m = useMessages(profileModalMessages);
  return (
    <div className="tab-content">
      <div className="str-message str-warning">
        ⚠️&ensp;
        <BoldText text={shared ? m.keyWarningShared : m.keyWarningApp} />
      </div>
      {shared && (
        <p className="str-hint">
          {m.sharedKey}
          {SUPPORT_URL && (
            <>
              {' '}
              <a href={SUPPORT_URL} target="_blank" rel="noopener noreferrer">
                {m.support}
              </a>
            </>
          )}
        </p>
      )}
      <NpubField npub={keyInfo.npubStr} />

      {keyInWindow ? (
        <p className="str-hint">{m.keyInWindow}</p>
      ) : (
        <div className="str-field">
          <span className="str-label">{m.nsec}</span>
          <div className="key-row">
            <code className="key-display">{nsecVisible ? keyInfo.nsecStr : '•'.repeat(32)}</code>
            {/* Always guarded (#323): the page can hide the panel the user opened. */}
            <GuardedButton
              type="button"
              className="str-icon-button"
              onClick={() => onNsecVisible(!nsecVisible)}
              aria-label={nsecVisible ? m.hide : m.reveal}
            >
              {nsecVisible ? '🙈' : '👁️'}
            </GuardedButton>
            {nsecVisible && <CopyButton text={keyInfo.nsecStr} label={m.copyNsec} guarded />}
          </div>
        </div>
      )}

      <div className="modal-actions">
        <button type="button" className="str-button str-outlined" onClick={onExportKey}>
          {m.exportKey}
        </button>
      </div>
    </div>
  );
}
