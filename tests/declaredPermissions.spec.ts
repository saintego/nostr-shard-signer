// Declared permissions (#286): what the bridge's `permissions` option can name.
import { expect, test } from '@playwright/test';
import { groupOfPermission, parseDeclared } from '../bunker/src/lib/declaredPermissions';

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
