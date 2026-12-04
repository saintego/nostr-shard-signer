// Backing up the key: the reminder (#37), the encrypted backup and the export view.
import { useCallback, useState } from 'react';
import type { SecretKeyRef, SetView } from './hookTypes';
import {
  type BackupMethod,
  countSignedEvent,
  encryptKeyBackup,
  recordBackup,
  shouldAskForBackup,
  snoozeBackupPrompt,
} from './lib/backup';
import { askInPopup, openConfirmPopup } from './lib/confirmPopup';
import { bytesToHex } from './lib/hex';
import type { KeyInfo } from './types';

interface Deps {
  readonly privateKeyRef: SecretKeyRef;
  readonly keyInfo: KeyInfo | null;
  readonly publishRelays: string[];
  readonly popupPrompts: boolean;
  readonly shared: boolean;
  readonly setView: SetView;
}

export function useKeyBackup({
  privateKeyRef,
  keyInfo,
  publishRelays,
  popupPrompts,
  shared,
  setView,
}: Deps) {
  // OAuth users who haven't backed up their key yet are asked to (#37).
  const [backupAsk, setBackupAsk] = useState(false);

  const noteSignedEvent = useCallback((pubkeyHex: string) => {
    countSignedEvent(pubkeyHex);
    setBackupAsk(shouldAskForBackup(pubkeyHex));
  }, []);

  const handleEncryptBackup = useCallback(
    (password: string) => {
      const pk = privateKeyRef.current;
      if (!pk) throw new Error('Not authenticated');
      return encryptKeyBackup(pk, password);
    },
    [privateKeyRef]
  );

  const handleBackedUp = useCallback(
    (method: BackupMethod) => {
      const pk = privateKeyRef.current;
      if (!pk || !keyInfo) return;
      setBackupAsk(false);
      recordBackup(pk, keyInfo.publicKeyHex, method, publishRelays);
    },
    [keyInfo, publishRelays, privateKeyRef]
  );

  // Shared mode: the key is shown in the popup, not in the iframe (#62).
  const handleExportKey = useCallback(() => {
    const pk = privateKeyRef.current;
    if (!popupPrompts || !pk || !keyInfo) {
      setView('export');
      return;
    }
    openConfirmPopup();
    askInPopup(
      {
        kind: 'export',
        nsecStr: keyInfo.nsecStr,
        npubStr: keyInfo.npubStr,
        privateKeyHex: bytesToHex(pk),
        shared,
      },
      (e) => handleBackedUp(e.backedUp)
    ).catch(() => setView('export'));
  }, [popupPrompts, keyInfo, shared, handleBackedUp, privateKeyRef, setView]);

  const handleBackupLater = useCallback(() => {
    if (keyInfo) snoozeBackupPrompt(keyInfo.publicKeyHex);
    setBackupAsk(false);
  }, [keyInfo]);

  return {
    backupAsk,
    setBackupAsk,
    noteSignedEvent,
    handleEncryptBackup,
    handleBackedUp,
    handleExportKey,
    handleBackupLater,
  };
}
