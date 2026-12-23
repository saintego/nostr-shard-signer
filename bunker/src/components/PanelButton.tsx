import { type ButtonHTMLAttributes, useContext } from 'react';
import { OpenedByPageContext } from '../lib/clickGuard';
import { GuardedButton } from './GuardedButton';

/**
 * A button of the profile panel that ends a session, changes the identity or
 * what the site may do, or shows the key. When the page opened the panel
 * (#221), it could do so under the user's click, or cover the rest: then the
 * button is guarded. After the user's own click on the avatar it's a plain one.
 */
export function PanelButton(props: ButtonHTMLAttributes<HTMLButtonElement>) {
  const byPage = useContext(OpenedByPageContext);
  return byPage ? <GuardedButton {...props} /> : <button {...props} />;
}
