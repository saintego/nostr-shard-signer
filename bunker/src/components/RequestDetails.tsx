import { useMessages } from '../lib/useMessages';
import { confirmViewMessages } from './ConfirmViewMessages';

/** "Show details": the request as the page sent it, for people who want to see it. */
export function RequestDetails({
  method,
  params,
}: {
  readonly method: string;
  readonly params: readonly string[];
}) {
  const m = useMessages(confirmViewMessages);
  let detail: string;
  try {
    detail =
      method === 'sign_event'
        ? JSON.stringify(JSON.parse(params[0] ?? ''), null, 2)
        : `Method: ${method}\n\nParams:\n${JSON.stringify(params, null, 2)}`;
  } catch (_) {
    detail = `Method: ${method}`;
  }
  return (
    <details className="confirm-details">
      <summary>{m.details}</summary>
      <pre id="confirm-detail">{detail}</pre>
    </details>
  );
}
