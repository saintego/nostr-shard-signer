// Registry events (kind 30078, signed by the root key), read from the relays.
const QUERY_TIMEOUT_MS = 10_000;

/** A relay's events for `filter`: all of them, or what arrived before the timeout. */
export function queryRelay(relayUrl, filter) {
  return new Promise((resolve, reject) => {
    const events = [];
    const subId = Math.random().toString(36).slice(2, 10);
    const ws = new WebSocket(relayUrl); // a bad URL throws, which rejects
    const timer = setTimeout(() => {
      ws.close();
      resolve(events);
    }, QUERY_TIMEOUT_MS);
    ws.onopen = () => ws.send(JSON.stringify(['REQ', subId, filter]));
    ws.onerror = () => {
      clearTimeout(timer);
      reject(new Error('WebSocket error'));
    };
    ws.onmessage = (e) => {
      const [type, id, event] = parseMessage(e.data);
      if (id !== subId) return;
      if (type === 'EVENT') events.push(event);
      if (type === 'EOSE') {
        clearTimeout(timer);
        ws.close();
        resolve(events);
      }
    };
  });
}

function parseMessage(data) {
  try {
    const msg = JSON.parse(data);
    return Array.isArray(msg) ? msg : [];
  } catch {
    return [];
  }
}

/** The clientId an event registers (its d-tag). */
export const clientIdOf = (event) => event.tags?.find((t) => t[0] === 'd')?.[1];

/** The newest event per clientId. */
export function newestByClientId(events) {
  const newest = new Map();
  for (const event of events) {
    const clientId = clientIdOf(event);
    if (!clientId) continue;
    const known = newest.get(clientId);
    if (!known || event.created_at > known.created_at) newest.set(clientId, event);
  }
  return newest;
}

export function allowedDomains(event) {
  try {
    return JSON.parse(event.content).allowed_domains || [];
  } catch {
    return [];
  }
}
