// Declared permissions (#286): what the bridge's `permissions` option can name.
import { expect, test } from '@playwright/test';
import {
  declaredToAsk,
  groupOfPermission,
  parseDeclared,
} from '../bunker/src/lib/declaredPermissions';
import type { AccountContext } from '../bunker/src/lib/grantsModel';

test('group names and NIP-46 permissions map to the signer’s groups', () => {
  expect(groupOfPermission('chats')).toBe('chats');
  expect(groupOfPermission(' Sync ')).toBe('sync');
  expect(groupOfPermission('sign_event:13')).toBe('chats'); // a seal
  expect(groupOfPermission('sign_event:1')).toBe('posting');
  expect(groupOfPermission('sign_event:443')).toBe('marmot');
  expect(groupOfPermission('nip44_decrypt')).toBe('chats');
  // Logins ask per host; unknown kinds and methods are ignored.
  expect(groupOfPermission('sign_event:22242')).toBeNull();
  expect(groupOfPermission('relayLogin')).toBeNull();
  expect(groupOfPermission('sign_event:9999')).toBeNull();
  expect(groupOfPermission('get_public_key')).toBeNull();
  expect(groupOfPermission('everything')).toBeNull();
});

test('the parameter: once per group, Create level, at most 20 entries read', () => {
  expect(parseDeclared('chats,nip44_decrypt,sync,bogus').map((t) => t.key)).toEqual([
    'chats:create',
    'sync:create',
  ]);
  expect(parseDeclared(null)).toEqual([]);
  expect(parseDeclared(`${'bogus,'.repeat(20)}chats`)).toEqual([]);
});

const NOW = 1_700_000_000_000;
const account = (o: Partial<AccountContext> = {}): AccountContext => ({
  kind: 'global',
  own: false,
  ownSince: NOW,
  otherSites: [],
  ...o,
});
const ask = (a: AccountContext, popupPrompts = true) =>
  declaredToAsk(
    parseDeclared('chats,marmot,sync,uploads'),
    { key: 'chats:create' },
    { account: a, row: () => undefined, now: NOW, popupPrompts }
  ).map((q) => `${q.target.key}${q.popup ? ' (popup)' : ''}`);

test('every declared group joins the first question; popup ones move it there (#294)', () => {
  // Another site: Marmot and Sync need the popup, Uploads doesn't. None is dropped.
  expect(ask(account())).toEqual([
    'marmot:create (popup)',
    'sync:create (popup)',
    'uploads:create',
  ]);
  expect(ask(account(), false)).toEqual(['marmot:create', 'sync:create', 'uploads:create']);
  // A trusted site in its first week, used elsewhere: Sync and Uploads, which it
  // would learn, are asked too, so Settings show the answer.
  expect(ask(account({ own: true, otherSites: ['b.example'] }))).toEqual([
    'marmot:create',
    'sync:create',
    'uploads:create',
  ]);
});

test('declared groups already set don’t join', () => {
  const set = declaredToAsk(
    parseDeclared('chats,sync'),
    { key: 'uploads:create' },
    {
      account: account(),
      row: (t) =>
        t.key === 'sync:create'
          ? { site: 's', pubkey: 'p', key: t.key, access: 'deny', basis: 'user', at: '' }
          : undefined,
      now: NOW,
      popupPrompts: true,
    }
  );
  expect(set.map((q) => q.target.key)).toEqual(['chats:create']);
});
