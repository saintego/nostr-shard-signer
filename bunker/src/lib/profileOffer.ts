// Own-clientId sign-in (#202): whether to offer publishing the sign-in
// account's name and picture (useProfileOffer.ts shows the step).

import type { NewProfile } from './globalAccount';

/**
 * The profile to offer, or null: only with a name or picture, once per
 * identity, and only when the relays answered and hold no profile (#153: no
 * answer isn't "none", and publishing then could replace a real profile).
 */
export function profileToOffer(
  signIn: { readonly name?: string; readonly picture?: string } | undefined,
  askedBefore: boolean,
  onRelays: readonly unknown[] | null
): NewProfile | null {
  if (!signIn?.name && !signIn?.picture) return null;
  if (askedBefore || onRelays === null || onRelays.length > 0) return null;
  return {
    ...(signIn.name ? { name: signIn.name } : {}),
    ...(signIn.picture ? { picture: signIn.picture } : {}),
  };
}
