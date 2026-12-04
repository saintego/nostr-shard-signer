// Reading from and writing to the registry relays.

/** Publish a signed Nostr event to a single relay via WebSocket. */
function publishToRelay(relayUrl, event) {
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => {
      try {
        ws.close();
      } catch (_) {}
      reject(new Error('Timeout'));
    }, 10_000);
    let ws;
    try {
      ws = new WebSocket(relayUrl);
    } catch (err) {
      clearTimeout(timer);
      reject(err);
      return;
    }
    ws.addEventListener('open', () => ws.send(JSON.stringify(['EVENT', event])));
    ws.addEventListener('error', () => {
      clearTimeout(timer);
      reject(new Error('WebSocket error'));
    });
    ws.addEventListener('message', (e) => {
      let msg;
      try {
        msg = JSON.parse(e.data);
      } catch {
        return;
      }
      if (!Array.isArray(msg) || msg[0] !== 'OK') return;
      clearTimeout(timer);
      ws.close();
      // msg[2] is the success boolean; msg[3] is an optional message
      msg[2] !== false ? resolve(msg) : reject(new Error(msg[3] || 'Relay rejected event'));
    });
  });
}

export function getRelayUrls(env) {
  return (env.RELAY_URLS || 'wss://relay.damus.io')
    .split(',')
    .map((u) => u.trim())
    .filter(Boolean);
}

/**
 * Broadcast to all configured relays and wait for every one to answer (or time
 * out): returning on the first OK would let the runtime cancel the other
 * sockets once the response is sent, leaving the event on a single relay.
 * Throws, naming each relay's failure, if no relay accepted the event.
 */
export async function broadcastEvent(env, event) {
  const relayUrls = getRelayUrls(env);

  const results = await Promise.allSettled(relayUrls.map((url) => publishToRelay(url, event)));
  const published = results.filter((r) => r.status === 'fulfilled').length;
  if (published === 0) {
    throw new Error(
      results.map((r, i) => `${relayUrls[i]}: ${r.reason?.message || r.reason}`).join('; ')
    );
  }
  return { published, total: relayUrls.length };
}

/** Fetch all events matching filter from one relay (until EOSE or timeout). */
export function queryRelay(relayUrl, filter) {
  return new Promise((resolve, reject) => {
    const events = [];
    let ws;
    const timer = setTimeout(() => {
      try {
        ws.close();
      } catch (_) {}
      reject(new Error('Timeout'));
    }, 10_000);
    try {
      ws = new WebSocket(relayUrl);
    } catch (err) {
      clearTimeout(timer);
      reject(err);
      return;
    }
    ws.addEventListener('open', () => ws.send(JSON.stringify(['REQ', 'sync', filter])));
    ws.addEventListener('error', () => {
      clearTimeout(timer);
      reject(new Error('WebSocket error'));
    });
    ws.addEventListener('message', (e) => {
      let msg;
      try {
        msg = JSON.parse(e.data);
      } catch {
        return;
      }
      if (!Array.isArray(msg) || msg[1] !== 'sync') return;
      if (msg[0] === 'EVENT') events.push(msg[2]);
      else if (msg[0] === 'EOSE' || msg[0] === 'CLOSED') {
        clearTimeout(timer);
        ws.close();
        msg[0] === 'EOSE'
          ? resolve(events)
          : reject(new Error(msg[2] || 'Relay closed the subscription'));
      }
    });
  });
}

/**
 * Send several events over one connection. Resolves with the ids the relay
 * accepted and the reasons it gave for rejecting the rest, once every event
 * is answered, or on timeout with those so far.
 */
export function publishEventsToRelay(relayUrl, events) {
  return new Promise((resolve) => {
    const accepted = new Set();
    const rejected = new Set();
    let answered = 0;
    let ws;
    const finish = () => {
      clearTimeout(timer);
      try {
        ws.close();
      } catch (_) {}
      resolve({ accepted, rejected: [...rejected] });
    };
    const timer = setTimeout(finish, 15_000);
    try {
      ws = new WebSocket(relayUrl);
    } catch (_) {
      finish();
      return;
    }
    ws.addEventListener('open', () => {
      for (const ev of events) ws.send(JSON.stringify(['EVENT', ev]));
    });
    ws.addEventListener('error', finish);
    ws.addEventListener('message', (e) => {
      let msg;
      try {
        msg = JSON.parse(e.data);
      } catch {
        return;
      }
      if (!Array.isArray(msg) || msg[0] !== 'OK') return;
      if (msg[2] !== false) accepted.add(msg[1]);
      else rejected.add(String(msg[3] || 'rejected'));
      if (++answered >= events.length) finish();
    });
  });
}
