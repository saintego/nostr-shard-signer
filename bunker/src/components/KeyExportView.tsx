import { useState, useEffect, useRef } from 'react';
import type { BackupMethod } from '../lib/backup';
import { format } from '../lib/i18n';
import { useMessages } from '../lib/useMessages';
import { BoldText } from './BoldText';
import { GuardedButton } from './GuardedButton';
import { keyExportMessages } from './KeyExportMessages';

interface Props {
  nsecStr: string;
  npubStr: string;
  /** Returns the key encrypted with the password (NIP-49 ncryptsec). */
  onEncrypt: (password: string) => string;
  /** The user copied or downloaded a backup. */
  onBackedUp: (method: BackupMethod) => void;
  onBack: () => void;
  /** Signed in through the shared project (src/lib/shared.ts), not the app's own. */
  shared?: boolean;
}

const MIN_PASSWORD = 8;

export function KeyExportView({
  nsecStr,
  npubStr,
  onEncrypt,
  onBackedUp,
  onBack,
  shared = false,
}: Props) {
  const m = useMessages(keyExportMessages);
  const [nsecVisible, setNsecVisible] = useState(false);
  const [nsecCopied, setNsecCopied] = useState(false);
  const [npubCopied, setNpubCopied] = useState(false);
  const autoHideTimer = useRef<ReturnType<typeof setTimeout> | null>(null);

  const [password, setPassword] = useState('');
  const [password2, setPassword2] = useState('');
  const [encrypting, setEncrypting] = useState(false);
  const [ncryptsec, setNcryptsec] = useState('');
  const [ncryptsecCopied, setNcryptsecCopied] = useState(false);
  const [backupError, setBackupError] = useState('');

  // Clear the auto-hide timer on unmount
  useEffect(() => {
    return () => {
      if (autoHideTimer.current !== null) clearTimeout(autoHideTimer.current);
    };
  }, []);

  const toggleNsec = () => {
    setNsecVisible((v) => {
      const next = !v;
      if (autoHideTimer.current !== null) clearTimeout(autoHideTimer.current);
      if (next) {
        // Auto-hide after 10 s
        autoHideTimer.current = setTimeout(() => setNsecVisible(false), 10_000);
      } else {
        autoHideTimer.current = null;
      }
      return next;
    });
  };

  const copyText = async (text: string, onCopied: (v: boolean) => void): Promise<boolean> => {
    try {
      await navigator.clipboard.writeText(text);
      onCopied(true);
      setTimeout(() => onCopied(false), 1500);
      return true;
    } catch (_) {
      return false;
    }
  };

  const createBackup = () => {
    if (password.length < MIN_PASSWORD) {
      setBackupError(format(m.tooShort, { count: MIN_PASSWORD }));
      return;
    }
    if (password !== password2) {
      setBackupError(m.mismatch);
      return;
    }
    setBackupError('');
    setEncrypting(true);
    // scrypt takes a moment and blocks: let the "Encrypting…" label render first.
    setTimeout(() => {
      try {
        setNcryptsec(onEncrypt(password));
        setPassword('');
        setPassword2('');
      } catch (e) {
        setBackupError((e as Error).message);
      } finally {
        setEncrypting(false);
      }
    }, 20);
  };

  // Needs allow-downloads on the iframe sandbox; Copy works without it.
  const downloadBackup = () => {
    const url = URL.createObjectURL(new Blob([`${ncryptsec}\n`], { type: 'text/plain' }));
    const a = document.createElement('a');
    a.href = url;
    a.download = `nostr-key-${npubStr.slice(0, 12)}.ncryptsec.txt`;
    a.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
    onBackedUp('ncryptsec');
  };

  return (
    <div id="view-export" className="view active">
      <div className="modal-header">
        <button type="button" className="str-icon-button" onClick={onBack} aria-label={m.back}>
          ←
        </button>
        <h3>{m.title}</h3>
      </div>

      <p>{m.intro}</p>

      <div className="str-field">
        <span className="str-label">{m.encrypted}</span>
        {ncryptsec ? (
          <>
            <div className="key-row">
              <code className="key-display">{ncryptsec}</code>
              <button
                type="button"
                className="str-icon-button"
                onClick={async () => {
                  if (await copyText(ncryptsec, setNcryptsecCopied)) onBackedUp('ncryptsec');
                }}
                aria-label={m.copyEncrypted}
              >
                {ncryptsecCopied ? '✓' : '⧉'}
              </button>
            </div>
            <button type="button" className="str-button str-outlined" onClick={downloadBackup}>
              {m.download}
            </button>
            <p className="str-hint">{m.saveHint}</p>
          </>
        ) : (
          <>
            <input
              className="str-input"
              type="password"
              autoComplete="new-password"
              placeholder={m.password}
              value={password}
              onChange={(e) => setPassword(e.target.value)}
            />
            <input
              className="str-input"
              type="password"
              autoComplete="new-password"
              placeholder={m.repeat}
              value={password2}
              onChange={(e) => setPassword2(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === 'Enter') createBackup();
              }}
            />
            {backupError && <p className="str-field-error">{backupError}</p>}
            <button
              type="button"
              className="str-button str-filled"
              onClick={createBackup}
              disabled={encrypting}
            >
              {encrypting ? m.encrypting : m.create}
            </button>
          </>
        )}
      </div>

      <div className="str-message str-warning">
        ⚠️&ensp;
        <BoldText text={m.warning} />
        <br />
        <BoldText text={shared ? m.warningShared : m.warningApp} />
      </div>

      <div className="str-field">
        <span className="str-label">{m.npub}</span>
        <div className="key-row">
          <code className="key-display">{npubStr}</code>
          <button
            type="button"
            className="str-icon-button"
            onClick={() => copyText(npubStr, setNpubCopied)}
            aria-label={m.copyNpub}
          >
            {npubCopied ? '✓' : '⧉'}
          </button>
        </div>
      </div>

      <div className="str-field">
        <span className="str-label">{m.nsec}</span>
        <div className="key-row">
          <code className="key-display">
            {nsecVisible ? nsecStr : '•'.repeat(Math.min(nsecStr.length, 40))}
          </code>
          <GuardedButton
            className="str-icon-button"
            onClick={toggleNsec}
            aria-label={nsecVisible ? m.hideNsec : m.revealNsec}
          >
            {nsecVisible ? '🙈' : '👁️'}
          </GuardedButton>
          {nsecVisible && (
            <GuardedButton
              className="str-icon-button"
              onClick={async () => {
                if (await copyText(nsecStr, setNsecCopied)) onBackedUp('nsec');
              }}
              aria-label={m.copyNsec}
            >
              {nsecCopied ? '✓' : '⧉'}
            </GuardedButton>
          )}
        </div>
      </div>
    </div>
  );
}
