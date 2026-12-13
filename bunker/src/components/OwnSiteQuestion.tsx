import { format } from '../lib/i18n';
import { useMessages } from '../lib/useMessages';
import { confirmViewMessages } from './ConfirmViewMessages';
import { grantsSettingMessages } from './GrantsSettingMessages';
import { SiteName } from './SiteName';
import { TrustedSiteDetails } from './TrustedSiteDetails';

/** "Trust this site?" (#272, #295), in the signer's popup only. */
export function OwnSiteQuestion({
  origin,
  onAnswer,
}: {
  readonly origin: string;
  readonly onAnswer: (a: 'approve' | 'reject') => void;
}) {
  const m = useMessages(grantsSettingMessages);
  const cm = useMessages(confirmViewMessages);
  let site = origin;
  try {
    site = new URL(origin).host;
  } catch (_) {}
  return (
    <div id="view-confirm" className="view active">
      <SiteName origin={origin} />
      <h3>{format(m.ownQuestion, { site })}</h3>
      <p className="confirm-summary">{format(m.ownSummary, { site })}</p>
      <TrustedSiteDetails />
      <div className="confirm-actions">
        <button
          type="button"
          className="str-button str-outlined"
          onClick={() => onAnswer('reject')}
        >
          {cm.reject}
        </button>
        <button type="button" className="str-button str-filled" onClick={() => onAnswer('approve')}>
          {cm.approve}
        </button>
      </div>
    </div>
  );
}
