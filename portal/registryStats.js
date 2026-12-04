import { fetchRootMeta } from './registrar.js';
import { allowedDomains, clientIdOf, queryRelay } from './registryEvents.js';

const LOCAL_HOSTS = ['localhost', '127.0.0.1', '[::1]'];

function hostOf(domain) {
  try {
    const url = domain.startsWith('http') ? domain : `https://${domain}`;
    return new URL(url).hostname.toLowerCase();
  } catch {
    return null;
  }
}

function showStats(events) {
  const hosts = new Set(
    events
      .flatMap(allowedDomains)
      .map(hostOf)
      .filter((host) => host !== null && !LOCAL_HOSTS.includes(host))
  );
  const plural = (n, word) => `<strong>${n}</strong> ${word}${n === 1 ? '' : 's'}`;
  const el = document.getElementById('registry-stats');
  el.innerHTML = `${plural(events.length, 'registered app')} · ${plural(hosts.size, 'domain')}`;
  el.style.display = 'block';
}

/**
 * Counts every clientId the root key has registered and their distinct
 * allowed domains (localhost excluded), read straight from the relays.
 * Updates as each relay answers; stays hidden if none does.
 */
export async function loadRegistryStats() {
  const { pubkey: rootPubkey, relays } = await fetchRootMeta();
  const { verifyEvent } = await import('https://cdn.jsdelivr.net/npm/nostr-tools@2/+esm');
  const newest = new Map();

  const add = (event) => {
    const clientId = clientIdOf(event);
    if (!clientId || event.pubkey !== rootPubkey) return;
    if (newest.get(clientId)?.created_at >= event.created_at) return;
    if (verifyEvent(event)) newest.set(clientId, event);
  };

  await Promise.allSettled(
    relays.map(async (relay) => {
      const events = await queryRelay(relay, { kinds: [30078], authors: [rootPubkey] });
      events.forEach(add);
      if (newest.size) showStats([...newest.values()]);
    })
  );
}
