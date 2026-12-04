// Claims and signed registry events in REGISTRY_KV.

const KV_PREFIX_CLAIM = 'claim:'; // claim:{clientId}  → JSON  (in REGISTRY_KV)
const KV_PREFIX_EVENT = 'event:'; // event:{clientId}  → signed registry event (in REGISTRY_KV)

export async function getClaim(env, clientId) {
  const raw = await env.REGISTRY_KV.get(KV_PREFIX_CLAIM + clientId);
  if (!raw) return null;
  try {
    return JSON.parse(raw);
  } catch {
    return null;
  }
}

export async function saveClaim(env, clientId, registrantHex, domains) {
  await env.REGISTRY_KV.put(KV_PREFIX_CLAIM + clientId, JSON.stringify({ registrantHex, domains }));
}

export async function saveEvent(env, clientId, event) {
  await env.REGISTRY_KV.put(KV_PREFIX_EVENT + clientId, JSON.stringify(event));
}

/** All stored registry events, keyed by clientId. */
export async function loadStoredEvents(env) {
  const events = new Map();
  let cursor;
  do {
    const page = await env.REGISTRY_KV.list({ prefix: KV_PREFIX_EVENT, cursor });
    for (const { name } of page.keys) {
      const raw = await env.REGISTRY_KV.get(name);
      try {
        if (raw) events.set(name.slice(KV_PREFIX_EVENT.length), JSON.parse(raw));
      } catch (_) {}
    }
    cursor = page.list_complete ? undefined : page.cursor;
  } while (cursor);
  return events;
}

export async function deleteClaim(env, clientId) {
  await env.REGISTRY_KV.delete(KV_PREFIX_CLAIM + clientId);
}
