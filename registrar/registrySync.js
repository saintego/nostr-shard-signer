// The registry sync: every relay and KV hold the newest event of every clientId.
import { getPublicKey, verifyEvent } from 'nostr-tools';
import { loadStoredEvents, saveEvent } from './claims.js';
import { getRootPrivkeyBytes } from './input.js';
import { getRelayUrls, publishEventsToRelay, queryRelay } from './relays.js';
import { jsonErr, jsonOk } from './responses.js';

const KV_HEALTH = 'health:last'; // report of the last sync (in REGISTRY_KV)
const SYNC_COOLDOWN_SEC = 300; // minimum gap between POST /sync runs
// A registration on fewer relays than this (or on fewer than all of them, when
// fewer relays are configured) makes /health report "degraded".
const MIN_HEALTHY_COPIES = 3;

function dTag(event) {
  return event.tags?.find((t) => t[0] === 'd')?.[1];
}

/**
 * Make every configured relay and KV hold the newest registry event of every
 * clientId. Stores and returns a health report.
 */
export async function syncRegistry(env) {
  const rootHex = getPublicKey(getRootPrivkeyBytes(env));
  const relayUrls = getRelayUrls(env);

  const stored = await loadStoredEvents(env);
  const reads = await Promise.allSettled(
    relayUrls.map((url) => queryRelay(url, { kinds: [30078], authors: [rootHex] }))
  );

  // Newest valid event per clientId across KV and all relays. Relay data is
  // untrusted: only events with a valid root signature count.
  const newest = new Map();
  const consider = (ev) => {
    const d = ev && dTag(ev);
    if (!d || ev.kind !== 30078 || ev.pubkey !== rootHex) return;
    const cur = newest.get(d);
    if (cur && (cur.id === ev.id || cur.created_at >= ev.created_at)) return;
    if (!verifyEvent(ev)) return;
    newest.set(d, ev);
  };
  for (const ev of stored.values()) consider(ev);
  for (const r of reads) if (r.status === 'fulfilled') r.value.forEach(consider);

  // Backfill KV (events published before KV storage existed, or updated
  // elsewhere).
  let kvBackfilled = 0;
  for (const [d, ev] of newest) {
    if (stored.get(d)?.id !== ev.id) {
      await saveEvent(env, d, ev);
      kvBackfilled++;
    }
  }

  // Re-send to each reachable relay whatever it lacks. Unreachable relays are
  // left for the next run.
  const copies = new Map([...newest.keys()].map((d) => [d, 0]));
  const relays = await Promise.all(
    relayUrls.map(async (url, i) => {
      if (reads[i].status === 'rejected') {
        return {
          url,
          reachable: false,
          error: reads[i].reason?.message || String(reads[i].reason),
        };
      }
      const held = new Set(reads[i].value.map((ev) => ev.id));
      const missing = [...newest.values()].filter((ev) => !held.has(ev.id));
      const { accepted, rejected } = missing.length
        ? await publishEventsToRelay(url, missing)
        : { accepted: new Set(), rejected: [] };
      // Some relays answer OK but never store the event (damus and snort did):
      // read the re-sent events back and count only what the relay returns.
      let kept = new Set();
      if (accepted.size) {
        await new Promise((r) => setTimeout(r, 2000));
        try {
          const after = await queryRelay(url, {
            kinds: [30078],
            authors: [rootHex],
            ids: [...accepted],
          });
          kept = new Set(after.map((ev) => ev.id));
        } catch (_) {}
      }
      for (const [d, ev] of newest) {
        if (held.has(ev.id) || kept.has(ev.id)) copies.set(d, copies.get(d) + 1);
      }
      const dropped = accepted.size - kept.size;
      return {
        url,
        reachable: true,
        missing: missing.length,
        repaired: kept.size,
        ...(dropped ? { dropped } : {}),
        ...(rejected.length ? { rejected } : {}),
      };
    })
  );

  const wanted = Math.min(MIN_HEALTHY_COPIES, relayUrls.length);
  const underReplicated = [...copies]
    .filter(([, n]) => n < wanted)
    .map(([clientId, n]) => ({ clientId, copies: n }));
  const reachable = relays.filter((r) => r.reachable).length;
  const report = {
    status: underReplicated.length === 0 && reachable * 2 >= relayUrls.length ? 'ok' : 'degraded',
    checkedAt: new Date().toISOString(),
    registrations: newest.size,
    kvBackfilled,
    relaysReachable: `${reachable}/${relayUrls.length}`,
    relays,
    underReplicated,
  };
  await env.REGISTRY_KV.put(KV_HEALTH, JSON.stringify(report));
  if (report.status !== 'ok') {
    console.warn('Registry sync degraded:', JSON.stringify(report));
  }
  return report;
}

export async function handleHealth(env) {
  const raw = await env.REGISTRY_KV.get(KV_HEALTH);
  return jsonOk(
    raw
      ? JSON.parse(raw)
      : { status: 'unknown', message: 'No sync has run yet. POST /sync to run one.' }
  );
}

export async function handleSync(env) {
  const raw = await env.REGISTRY_KV.get(KV_HEALTH);
  const last = raw ? JSON.parse(raw) : null;
  const ageSec = last ? (Date.now() - Date.parse(last.checkedAt)) / 1000 : Infinity;
  if (ageSec < SYNC_COOLDOWN_SEC) {
    return jsonErr(
      'Sync ran ' +
        Math.round(ageSec) +
        's ago; try again in ' +
        Math.ceil(SYNC_COOLDOWN_SEC - ageSec) +
        's. GET /health shows its report.',
      429
    );
  }
  return jsonOk(await syncRegistry(env));
}
