import { currentPubkey } from './account.js';
import { escapeHtml, showResult } from './dom.js';
import { fetchRootMeta } from './registrar.js';
import { allowedDomains, newestByClientId, queryRelay } from './registryEvents.js';

/** Every relay's answer: each may hold a different subset, or an older version. */
async function fetchRegistrations(owner) {
  const { pubkey: rootPubkey, relays } = await fetchRootMeta();
  const filter = { kinds: [30078], authors: [rootPubkey], '#p': [owner] };
  const results = await Promise.allSettled(relays.map((r) => queryRelay(r, filter)));
  return newestByClientId(results.flatMap((r) => (r.status === 'fulfilled' ? r.value : [])));
}

function registrationCard([clientId, event]) {
  const shortId = clientId.length > 32 ? `${clientId.slice(0, 32)}…` : clientId;
  const badges = allowedDomains(event).map(
    (d) => `<span class="domain-badge">${escapeHtml(d)}</span>`
  );
  const date = new Date(event.created_at * 1000).toLocaleDateString();
  return `
    <div class="reg-card">
      <div class="reg-client-id">
        <code title="${escapeHtml(clientId)}">${escapeHtml(shortId)}</code>
        <button class="copy-btn" data-copy="${escapeHtml(clientId)}">Copy ID</button>
      </div>
      <div class="reg-domains">${badges.join('')}</div>
      <div class="reg-date">Registered ${escapeHtml(date)}</div>
    </div>`;
}

function showRegistrations(el, registrations) {
  el.style.display = 'block';
  el.className = '';
  el.innerHTML = `<div class="reg-list">${[...registrations].map(registrationCard).join('')}</div>`;
  for (const btn of el.querySelectorAll('.copy-btn')) {
    btn.onclick = async () => {
      await navigator.clipboard.writeText(btn.dataset.copy);
      btn.textContent = 'Copied!';
      setTimeout(() => {
        btn.textContent = 'Copy ID';
      }, 1500);
    };
  }
}

/** The My Registrations tab. */
export async function loadRegistrations() {
  const result = document.getElementById('result-registrations');
  const btn = document.getElementById('btn-load-registrations');
  const owner = currentPubkey();
  if (!owner) {
    showResult(result, 'warning', 'Connect your Nostr key first.');
    return;
  }
  btn.disabled = true;
  btn.textContent = 'Loading…';
  result.style.display = 'none';
  try {
    const registrations = await fetchRegistrations(owner);
    if (registrations.size) showRegistrations(result, registrations);
    else showResult(result, 'info', 'No registrations found for your key.');
  } catch (e) {
    showResult(result, 'error', `Failed to load: ${e.message}`);
  } finally {
    btn.disabled = false;
    btn.textContent = 'Refresh';
  }
}
