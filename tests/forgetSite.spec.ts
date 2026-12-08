// Removing a site from an identity (#303): the grants store forgets that
// site's rows for that identity, and only those.
import { expect, test } from '@playwright/test';

const A = 'https://a.example';
const B = 'https://b.example';
const ME = 'a'.repeat(64);
const OTHER = 'b'.repeat(64);

test('the store forgets one site for one identity: grants, mark, records, Activity', async () => {
  const store = new Map<string, string>();
  const g = globalThis as { localStorage?: unknown };
  const had = g.localStorage;
  g.localStorage = {
    getItem: (k: string) => store.get(k) ?? null,
    setItem: (k: string, val: string) => void store.set(k, val),
    removeItem: (k: string) => void store.delete(k),
  };
  try {
    // grantsStore imports Evolu's browser store, which listens on the global
    // scope when loaded; only the local store runs here.
    const scope = globalThis as Record<string, unknown>;
    scope.addEventListener ??= () => {};
    scope.removeEventListener ??= () => {};
    const { localGrants } = await import('../bunker/src/lib/grantsStore.ts');
    const grants = localGrants();
    for (const [site, pubkey] of [
      [A, ME],
      [B, ME],
      [A, OTHER],
    ] as const) {
      await grants.setGrant(site, pubkey, 'posting:create', 'allow', 'user');
      await grants.markSite({ site, pubkey, since: '2026-01-01T00:00:00.000Z', own: false });
      await grants.saveRecord({
        site,
        pubkey,
        address: '30078:x:y',
        lastSigned: 'e',
        added: [],
        created: true,
      });
      await grants.log({
        site,
        pubkey,
        at: '2026-01-01T00:00:00.000Z',
        method: 'sign_event',
        kind: 1,
        eventId: null,
        summary: null,
        silent: true,
        group: null,
        created: false,
      });
    }
    await grants.forgetSite(A, ME);
    const left = grants.snapshot();
    const pairs = (rows: readonly { site: string; pubkey: string }[]) =>
      rows.map((r) => `${r.site} ${r.pubkey.slice(0, 1)}`).sort();
    const expected = [`${A} b`, `${B} a`];
    expect(pairs(left.grants)).toEqual(expected);
    expect(pairs(left.sites)).toEqual(expected);
    expect(pairs(left.records)).toEqual(expected);
    expect(pairs(left.activity)).toEqual(expected);
  } finally {
    g.localStorage = had;
  }
});
