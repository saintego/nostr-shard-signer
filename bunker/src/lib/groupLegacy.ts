// Choices made before permission groups (#272) carry over: "Don't ask again"
// for private chats (#252) is the chats group's Allow, and remembered Marmot
// kinds (#257) the Marmot group's. Read only; the group's own row wins.

import { areChatsAllowed } from './chatAccess';
import type { GrantTarget } from './groups';
import type { GrantRow } from './grantsModel';
import { loadRememberedKinds } from './remember';

const MARMOT_KINDS = [450, 443, 30443];

export function legacyGrant(
  origin: string,
  pubkey: string,
  target: GrantTarget
): GrantRow | undefined {
  const allowed =
    target.key === 'chats:create'
      ? areChatsAllowed(origin, pubkey)
      : target.key === 'marmot:create' &&
        MARMOT_KINDS.some((k) => loadRememberedKinds(origin, pubkey).has(k));
  return allowed
    ? { site: origin, pubkey, key: target.key, access: 'allow', basis: 'user', at: '' }
    : undefined;
}
