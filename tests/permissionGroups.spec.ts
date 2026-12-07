// Permission groups (#272): what a request is for, what each site may do, and
// what always asks. Pure: the group rule, the access decision and the queue.
import {
  addRootWrap,
  createCompatibleVault,
  passkeyRootWrap,
  randomBytes,
  removeRootWrap,
  signerRootWrap,
  unwrap,
  type VaultContext,
  vaultEvent,
} from '@evolustr/core';
import { isAdditiveVaultUpdate } from '@evolustr/signer';
import { expect, test } from '@playwright/test';
import { finalizeEvent, generateSecretKey, getPublicKey } from 'nostr-tools/pure';
import { explainRelayError } from '../bunker/src/lib/evolustrRelays';
import { answerGroup, DENIED } from '../bunker/src/lib/groupQueue';
import { type EventFacts, eventVerdict, otherVerdict } from '../bunker/src/lib/groupRule';
import { hostTarget, levelTarget, parseGrantKey } from '../bunker/src/lib/groups';
import {
  type AccountContext,
  accessVerdict,
  firstUseSince,
  type GrantRow,
  LEARNING_MS,
  sitesWithChats,
} from '../bunker/src/lib/grantsModel';
import { parseSiteGrant } from '../bunker/src/lib/siteGrant';

const NOW = 1_700_000_000;
const sign = { action: 'sign' } as const;
const facts = (kind: number, o: Partial<EventFacts> = {}): EventFacts => ({
  evt: { kind, created_at: NOW, tags: [], content: '' },
  trust: sign,
  current: null,
  isProtected: false,
  removes: false,
  own: false,
  ...o,
});
const grantOf = (f: EventFacts) => {
  const v = eventVerdict(f);
  return v.action === 'grant' ? v.target.key : v;
};

test.describe('the group rule', () => {
  test('requests go to their group and level', () => {
    expect(grantOf(facts(1))).toBe('posting:create');
    expect(grantOf(facts(7))).toBe('posting:create');
    expect(grantOf(facts(30023, { current: { tags: [], content: 'old' } }))).toBe(
      'posting:replace'
    );
    expect(grantOf(facts(13))).toBe('chats:create');
    expect(grantOf(facts(450))).toBe('marmot:create');
    expect(grantOf(facts(30443, { current: { tags: [], content: 'x' } }))).toBe('marmot:create');
    expect(grantOf(facts(0))).toBe('profile:create');
    expect(grantOf(facts(0, { current: { tags: [], content: '{}' } }))).toBe('profile:replace');
    expect(grantOf(facts(30078))).toBe('lists:create');
    expect(grantOf(facts(10003, { current: { tags: [['e', 'a']], content: '' } }))).toBe(
      'lists:create'
    );
    expect(
      grantOf(facts(10003, { current: { tags: [['e', 'a']], content: '' }, removes: true }))
    ).toBe('lists:replace');
    expect(eventVerdict(facts(4)).action).toBe('kind'); // unknown: today's question per kind
  });

  test('creating a first inbox relay list on another site asks in the popup', () => {
    expect(eventVerdict(facts(10050))).toEqual({ action: 'ask', reason: 'redirect', popup: true });
    expect(eventVerdict(facts(10051))).toEqual({ action: 'ask', reason: 'redirect', popup: true });
    expect(eventVerdict(facts(10002)).action).toBe('ask');
    // On the account's own site it's the group's Create.
    expect(grantOf(facts(10050, { own: true }))).toBe('chats:create');
    // Replacing one always asks; publishing the same one again doesn't.
    const current = { tags: [['relay', 'wss://a']], content: '' };
    expect(
      eventVerdict(facts(10050, { own: true, current: { ...current, content: 'x' } }))
    ).toEqual({
      action: 'ask',
      reason: 'redirect',
      popup: true,
    });
    expect(
      grantOf(facts(10050, { current, evt: { kind: 10050, created_at: NOW, ...current } }))
    ).toBe('chats:create');
  });

  test('a relay login granted for one relay is not one for another', () => {
    const login = (relay: string, inboxRelay = false) =>
      facts(22242, {
        evt: { kind: 22242, created_at: NOW, tags: [['relay', relay]], content: '' },
        inboxRelay,
      });
    const a = grantOf(login('wss://relay.a.example'));
    const b = grantOf(login('wss://relay.b.example/'));
    expect(a).toBe('relayLogin@relay.a.example');
    expect(b).toBe('relayLogin@relay.b.example');
    expect(a).not.toBe(b);
    // The user's inbox relays serve their private messages: the chats group.
    expect(grantOf(login('wss://inbox.example', true))).toBe('chats:create');
  });

  test('uploads: Blossom delete is Replace or delete; other web logins per host', () => {
    const blossom = (t: string) =>
      facts(24242, { evt: { kind: 24242, created_at: NOW, tags: [['t', t]], content: '' } });
    expect(grantOf(blossom('upload'))).toBe('uploads:create');
    expect(grantOf(blossom('delete'))).toBe('uploads:replace');
    const http = (u: string, mediaHost = false) =>
      facts(27235, {
        evt: { kind: 27235, created_at: NOW, tags: [['u', u]], content: '' },
        mediaHost,
      });
    expect(grantOf(http('https://nostr.build/upload', true))).toBe('uploads:create');
    expect(grantOf(http('https://bank.example/api'))).toBe('webLogin@bank.example');
  });

  test('what always asks: another site’s data, deleting what isn’t this site’s, vanishing', () => {
    expect(
      eventVerdict(facts(30078, { trust: { action: 'ask', reason: 'not-last-writer' } }))
    ).toEqual({ action: 'ask', reason: 'not-last-writer', popup: true });
    expect(eventVerdict(facts(5))).toEqual({
      action: 'ask',
      reason: 'not-own-delete',
      popup: true,
    });
    expect(grantOf(facts(5, { deletesOwn: true }))).toBe('posting:replace');
    expect(eventVerdict(facts(62)).action).toBe('ask');
    expect(eventVerdict(facts(1, { trust: { action: 'refuse', reason: 'future' } }))).toEqual({
      action: 'refuse',
      reason: 'future',
    });
  });

  test('decrypts: chats and this app’s vault by group, anything else asks', () => {
    expect(otherVerdict({ method: 'nip44_decrypt', chatDecrypt: true })).toEqual({
      action: 'grant',
      target: { ...levelTarget('chats', 'create'), part: 'read' },
    });
    expect(otherVerdict({ method: 'nip44_decrypt', ownVaultDecrypt: true })).toEqual({
      action: 'grant',
      target: { ...levelTarget('sync', 'create'), part: 'read' },
    });
    expect(otherVerdict({ method: 'nip44_decrypt' }).action).toBe('ask');
    expect(otherVerdict({ method: 'nip44_encrypt' }).action).toBe('sign');
  });
});

test.describe('vaults (evolustr SPEC §5.5 rule 2, #76)', () => {
  const sk = generateSecretKey();
  const pubkey = getPublicKey(sk);
  const appId = 'https://app.example';
  const ctx: VaultContext = { pubkey, appId };
  const r = randomBytes(16);
  const base = unwrap(
    createCompatibleVault(ctx, {
      s: randomBytes(16),
      r,
      nip44Ct: 'ct',
      now: NOW - 100,
      rootWraps: [signerRootWrap(ctx, randomBytes(32), 'sig1', r)],
    })
  );
  const current = (() => {
    const e = vaultEvent(ctx, base, NOW - 50);
    return finalizeEvent({ ...e, tags: e.tags.map((t) => [...t]) }, sk);
  })();
  const vaultOf = (next: typeof base) => {
    const check = isAdditiveVaultUpdate(
      current,
      { ...vaultEvent(ctx, next, NOW), pubkey },
      appId,
      pubkey,
      {
        now: NOW,
      }
    );
    const evt = vaultEvent(ctx, next, NOW);
    return eventVerdict(
      facts(30078, {
        evt: { ...evt, tags: evt.tags.map((t) => [...t]) },
        isProtected: true,
        trust: { action: 'ask', reason: 'protected' },
        vault: check.ok ? (check.value.create ? 'create' : 'additive') : 'other',
      })
    );
  };

  test('adding a wrap to this app’s vault goes by Sync', () => {
    const added = unwrap(
      addRootWrap(base, passkeyRootWrap(ctx, randomBytes(32), 'app.example', 'c1', r))
    );
    expect(vaultOf(added)).toEqual({
      action: 'grant',
      target: { ...levelTarget('sync', 'create'), part: 'write' },
    });
  });

  test('a vault update that drops a wrap asks', () => {
    expect(vaultOf(removeRootWrap(base, 'signer', 'sig1'))).toEqual({
      action: 'ask',
      reason: 'protected',
      popup: true,
    });
  });
});

test.describe('what each site may do', () => {
  const chats = levelTarget('chats', 'create');
  const posting = levelTarget('posting', 'create');
  const global = (o: Partial<AccountContext> = {}): AccountContext => ({
    kind: 'global',
    own: false,
    ownSince: Date.now(),
    otherSites: [],
    ...o,
  });
  const row = (access: GrantRow['access'], basis: GrantRow['basis'] = 'user'): GrantRow => ({
    site: 'https://a.example',
    pubkey: 'p',
    key: chats.key,
    access,
    basis,
    at: '2026-12-01T00:00:00.000Z',
  });
  const now = Date.now();

  test('a site-only account’s site asks nothing', () => {
    expect(
      accessVerdict(chats, undefined, { ...global(), kind: 'site-only', own: true }, now, true)
    ).toEqual({
      action: 'sign',
    });
  });

  test('the own site learns in its first week, then asks once per group', () => {
    const lists = levelTarget('lists', 'create');
    expect(accessVerdict(lists, undefined, global({ own: true }), now, true).action).toBe('learn');
    const old = global({ own: true, ownSince: now - LEARNING_MS - 1 });
    expect(accessVerdict(levelTarget('lists', 'create'), undefined, old, now, true)).toEqual({
      action: 'ask-group',
      popup: false,
      reconfirm: false,
    });
  });

  test('the own site switch: once a second site uses the identity, chats ask once there', () => {
    const own = global({ own: true });
    expect(accessVerdict(chats, row('allow', 'learned'), own, now, true).action).toBe('sign');
    const shared = global({ own: true, otherSites: ['b.example'] });
    expect(accessVerdict(chats, row('allow', 'learned'), shared, now, true)).toEqual({
      action: 'ask-group',
      popup: true,
      reconfirm: true,
    });
    // Once the user confirmed it, it stays.
    expect(accessVerdict(chats, row('allow', 'user'), shared, now, true).action).toBe('sign');
    // Posting doesn't leak other sites' data: no question.
    expect(
      accessVerdict(posting, { ...row('allow', 'learned'), key: posting.key }, shared, now, true)
        .action
    ).toBe('sign');
    // Not learned silently while another site already uses it.
    expect(accessVerdict(chats, undefined, shared, now, true).action).toBe('ask-group');
  });

  test('posting is allowed on every site until the user changes it', () => {
    expect(accessVerdict(posting, undefined, global(), now, true).action).toBe('sign');
    const denied = { ...row('deny'), key: posting.key };
    expect(accessVerdict(posting, denied, global(), now, true).action).toBe('refuse');
  });

  test('another site: chats ask in the popup; Allow, Ask and Deny apply', () => {
    expect(accessVerdict(chats, undefined, global(), now, true)).toEqual({
      action: 'ask-group',
      popup: true,
      reconfirm: false,
    });
    const lists = levelTarget('lists', 'create');
    expect(accessVerdict(lists, undefined, global(), now, true)).toEqual({
      action: 'ask-group',
      popup: false,
      reconfirm: false,
    });
    expect(accessVerdict(chats, row('allow'), global(), now, true).action).toBe('sign');
    expect(accessVerdict(chats, row('ask'), global(), now, true).action).toBe('ask-request');
    expect(accessVerdict(chats, row('deny'), global(), now, true).action).toBe('refuse');
  });

  test('the avatar’s dot: a grant’s first use without a question, not every use', () => {
    const use = (at: string, group: string | null, silent = true) => ({
      site: 'https://b.example',
      pubkey: 'pk',
      at,
      silent,
      group,
    });
    const posts = [
      use('2026-01-01T00:00:00Z', 'posting:create'),
      use('2026-01-02T00:00:00Z', 'posting:create'),
    ];
    const site = 'https://b.example';
    expect(firstUseSince(posts, site, 'pk', '')).toBe(true);
    // Looked after the first post: more posts don't light it again.
    expect(firstUseSince(posts, site, 'pk', '2026-01-01T12:00:00Z')).toBe(false);
    // A new grant used for the first time does.
    const upload = [...posts, use('2026-01-03T00:00:00Z', 'uploads:create')];
    expect(firstUseSince(upload, site, 'pk', '2026-01-01T12:00:00Z')).toBe(true);
    // Questions the user answered, and other sites, don't count.
    const asked = [...posts, use('2026-01-03T00:00:00Z', null, false)];
    expect(firstUseSince(asked, site, 'pk', '2026-01-01T12:00:00Z')).toBe(false);
    expect(firstUseSince(posts, 'https://c.example', 'pk', '')).toBe(false);
  });

  test('“Site A can also read these chats”', () => {
    const rows = [row('allow'), { ...row('deny'), site: 'https://c.example' }];
    expect(sitesWithChats(rows, 'https://b.example', 'p')).toEqual(['https://a.example']);
    expect(sitesWithChats(rows, 'https://a.example', 'p')).toEqual([]);
  });

  test('grant keys read back; unknown ones are ignored', () => {
    expect(parseGrantKey('chats:create')).toEqual(chats);
    expect(parseGrantKey('relayLogin@relay.example')).toEqual(
      hostTarget('relayLogin', 'relay.example')
    );
    expect(parseGrantKey('chats:delete')).toBeNull();
    expect(parseGrantKey('evil@x y')).toBeNull();
  });

  test('the grant carries the grants key and own-site marks, checked', () => {
    const k = 'ab'.repeat(32);
    const grant = parseSiteGrant({
      storeKey: k,
      grantsKey: k,
      active: 'cd'.repeat(32),
      identities: [
        { secretKey: k, pubkey: 'cd'.repeat(32), label: null, own: true, pairedElsewhere: 'yes' },
      ],
    });
    expect(grant?.grantsKey).toBe(k);
    expect(grant?.identities[0]?.own).toBe(true);
    expect(grant?.identities[0]?.pairedElsewhere).toBeUndefined();
  });
});

test('the queue: Allow lets waiting requests of the group through, Deny refuses them', () => {
  const log: string[] = [];
  const item = (name: string, key: string) => ({
    name,
    pubkey: 'p',
    target: parseGrantKey(key) ?? undefined,
    question: {},
    resolve: () => log.push(`${name}:ok`),
    reject: (e: Error) => log.push(`${name}:${e.message}`),
  });
  const left = answerGroup(
    [item('a', 'chats:create'), item('b', 'posting:create'), item('c', 'chats:create')],
    'allow'
  );
  expect(log).toEqual(['a:ok', 'c:ok']);
  expect(left.map((i) => i.name)).toEqual(['b']);
  log.length = 0;
  answerGroup([item('a', 'chats:create'), item('c', 'chats:create')], 'deny');
  expect(log).toEqual([`a:${DENIED}`, `c:${DENIED}`]);
  log.length = 0;
  const asked = answerGroup([item('a', 'chats:create'), item('c', 'chats:create')], 'ask');
  expect(log).toEqual(['a:ok']);
  expect(asked[0]?.question).toBeUndefined(); // now asks about each request
});

test('relays Evolustr names (evolustr #70) are shown with why, without probing', async () => {
  const text = await explainRelayError(
    'Not every relay answered: wss://auth.example (auth-required: login)',
    [],
    'en',
    async () => {
      throw new Error('should not probe');
    },
    [{ url: 'wss://auth.example', reason: 'auth-required: login' }, { url: 'wss://slow.example' }]
  );
  expect(text).toBe(
    'wss://auth.example didn’t answer (it asks for a login). wss://slow.example didn’t answer. Remove it from your relays in Settings, or try again later.'
  );
});
