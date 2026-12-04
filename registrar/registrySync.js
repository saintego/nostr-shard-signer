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
 * Newest valid event per clientId across KV and all relays. Relay data is
 * untrusted: only events with a valid root signature count.
 */
function newestEvents(events, rootHex) {
  const newest = new Map();
  for (const ev of events) {
    const d = ev && dTag(ev);
    if (!d || ev.kind !== 30078 || ev.pubkey !== rootHex) continue;
    const cur = newest.get(d);
    if (cur && (cur.id === ev.id || cur.created_at >= ev.created_at)) continue;
    if (verifyEvent(ev)) newest.set(d, ev);
  }
  return newest;
}

/**
 * The re-sent events the relay really stored. Some relays answer OK but never
 * store the event (damus and snort did): read them back and count only those.
 */
async function keptEvents(url, accepted, rootHex) {
  if (!accepted.size) return [];
  await new Promise((r) => setTimeout(r, 2000));
  const filter = { kinds: [30078], authors: [rootHex], ids: [...accepted] };
  const after = await queryRelay(url, filter).catch(() => []);
  return after.map((ev) => ev.id);
}

/** Re-send what a relay lacks. Returns its part of the report and the event ids it now holds. */
async function repairRelay(url, read, newest, rootHex) {
  if (read.status === 'rejected') {
    const error = read.reason?.message || String(read.reason);
    return { report: { url, reachable: false, error }, holds: new Set() };
  }
  const held = read.value.map((ev) => ev.id);
  const missing = [...newest.values()].filter((ev) => !held.includes(ev.id));
  const { accepted, rejected } = missing.length
    ? await publishEventsToRelay(url, missing)
    : { accepted: new Set(), rejected: [] };
  const kept = new Set(await keptEvents(url, accepted, rootHex));
  const dropped = accepted.size - kept.size;
  return {
    report: {
      url,
      reachable: true,
      missing: missing.length,
      repaired: kept.size,
      ...(dropped ? { dropped } : {}),
      ...(rejected.length ? { rejected } : {}),
    },
    holds: new Set([...held, ...kept]),
  };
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

  const newest = newestEvents(
    [...stored.values(), ...reads.flatMap((r) => (r.status === 'fulfilled' ? r.value : []))],
    rootHex
  );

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
  const repairs = await Promise.all(
    relayUrls.map((url, i) => repairRelay(url, reads[i], newest, rootHex))
  );
  const relays = repairs.map((r) => r.report);
  const copies = [...newest].map(([clientId, ev]) => ({
    clientId,
    copies: repairs.filter((r) => r.holds.has(ev.id)).length,
  }));

  const wanted = Math.min(MIN_HEALTHY_COPIES, relayUrls.length);
  const underReplicated = copies.filter((c) => c.copies < wanted);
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
