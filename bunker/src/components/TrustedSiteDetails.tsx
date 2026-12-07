import { useMessages } from '../lib/useMessages';
import { grantsSettingMessages } from './GrantsSettingMessages';

/**
 * "What a trusted site may do" (#295): everything trusting a site changes, hidden until opened.
 * `madeHere`: the account was made on this site, so it was trusted without a choice.
 */
export function TrustedSiteDetails({ madeHere = false }: { readonly madeHere?: boolean }) {
  const m = useMessages(grantsSettingMessages);
  return (
    <details className="confirm-details trusted-details">
      <summary>{m.trustedDetails}</summary>
      <ul>
        {madeHere && <li>{m.trustedMadeHere}</li>}
        <li>{m.trustedLearns}</li>
        <li>{m.trustedPopupGroups}</li>
        <li>{m.trustedRelays}</li>
        <li>{m.trustedOthers}</li>
        <li>{m.trustedStillAsks}</li>
      </ul>
    </details>
  );
}
