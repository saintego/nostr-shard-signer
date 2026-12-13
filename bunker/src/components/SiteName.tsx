import { useMessages } from '../lib/useMessages';
import { confirmViewMessages } from './ConfirmViewMessages';

/**
 * Who asks (#272 C): the site's host large and its full origin under it.
 * Hosts come from the browser's URL parser, so internationalized names show as
 * punycode (xn--…), never as a look-alike.
 */
export function SiteName({ origin }: { readonly origin: string }) {
  const m = useMessages(confirmViewMessages);
  let host = origin;
  try {
    host = new URL(origin).host;
  } catch (_) {}
  return (
    <div className="site-name">
      <p className="str-hint">{m.asksPrefix}</p>
      <p className="site-name-host">{host}</p>
      {host !== origin && <p className="str-hint site-name-origin">{origin}</p>}
    </div>
  );
}
