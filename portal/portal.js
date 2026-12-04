// The developer portal's entry. Its settings: /nostr-shard-signer/site-config.js.
import { currentPubkey, watchAccount } from './account.js';
import { wireForms } from './forms.js';
import { loadRegistrations } from './registrations.js';
import { loadRegistryStats } from './registryStats.js';

const { portalClientId, signerOrigin } = window.NOSTR_SHARD_SITE;

// Initialize the bridge (required once)
window.NostrBridge?.init({
  clientId: portalClientId,
  bunkerOrigin: signerOrigin, // its own origin (#60), not this page's
});

function selectTab(btn) {
  for (const el of document.querySelectorAll('.tab-btn, .panel')) el.classList.remove('active');
  btn.classList.add('active');
  document.getElementById(`tab-${btn.dataset.tab}`).classList.add('active');
  if (btn.dataset.tab === 'registrations' && currentPubkey()) loadRegistrations();
}

watchAccount();
wireForms();
for (const btn of document.querySelectorAll('.tab-btn')) btn.onclick = () => selectTab(btn);
document.getElementById('btn-load-registrations').onclick = loadRegistrations;
loadRegistryStats().catch(() => {});
