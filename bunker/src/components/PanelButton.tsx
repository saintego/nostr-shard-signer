import type { ButtonHTMLAttributes } from 'react';
import { GuardedButton } from './GuardedButton';

/**
 * A button of the profile panel that ends a session, changes the identity or
 * what the site may do, or shows the key: always guarded (#323, D22). A click
 * on the avatar doesn't show that the user sees the panel: the page owns the
 * frame, so it can make it transparent over its own bait, or hide the panel
 * once it's open. A panel the page opened (#221) also drops every click for a
 * moment (ProfileModal).
 */
export function PanelButton(props: ButtonHTMLAttributes<HTMLButtonElement>) {
  return <GuardedButton {...props} />;
}
