import { useState } from 'react';
import { kindLabel } from '../lib/approval';
import { approvalMessages } from '../lib/approvalMessages';
import { loadRememberedKinds, saveRememberedKinds } from '../lib/remember';
import { useMessages } from '../lib/useMessages';
import { grantsSettingMessages } from './GrantsSettingMessages';

/**
 * Kinds the signer has no group for, which the user ticked "Don't ask again"
 * for (#257); unticking one makes it ask again (#272).
 */
export function RememberedKinds({
  origin,
  pubkey,
}: {
  readonly origin: string;
  readonly pubkey: string;
}) {
  const m = useMessages(grantsSettingMessages);
  const kindText = useMessages(approvalMessages);
  const [kinds, setKinds] = useState(() => loadRememberedKinds(origin, pubkey));
  if (kinds.size === 0) return null;
  const forget = (kind: number) => {
    const left = new Set([...kinds].filter((k) => k !== kind));
    saveRememberedKinds(origin, pubkey, left);
    setKinds(left);
  };
  return (
    <div className="grant-group">
      <h5>{m.otherKinds}</h5>
      {[...kinds].map((kind) => (
        <label key={kind} className="str-checkbox">
          <input type="checkbox" checked onChange={() => forget(kind)} />
          {kindLabel(kind, kindText)}
        </label>
      ))}
    </div>
  );
}
