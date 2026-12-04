// The connected Nostr key, and the parts of the page that depend on it.
let pubkey = null;
let authReceived = false;

export const currentPubkey = () => pubkey;

const shortPubkey = (hex) => `${hex.slice(0, 8)}…${hex.slice(-6)}`;

function showConnected(hex) {
  pubkey = hex;
  const display = document.getElementById('pubkey-display');
  display.textContent = shortPubkey(hex);
  display.style.display = 'inline';
  document.getElementById('gate-logged-out').style.display = 'none';
  document.getElementById('app').style.display = 'block';
}

function showDisconnected() {
  pubkey = null;
  document.getElementById('pubkey-display').style.display = 'none';
  document.getElementById('app').style.display = 'none';
  document.getElementById('gate-logged-out').style.display = 'block';
}

/** Follow the bridge's login state, and show the app at once if a key is already connected. */
export async function watchAccount() {
  window.addEventListener('message', (e) => {
    // Bridge dispatches AUTH_STATE with origin === '' (synthetic event)
    if (e.data?.type !== 'AUTH_STATE' || e.origin !== '') return;
    authReceived = true;
    if (!e.data.loggedIn) showDisconnected();
    else if (e.data.pubkey) showConnected(e.data.pubkey);
  });
  try {
    const hex = await window.nostr?.getPublicKey();
    if (hex && !authReceived) showConnected(hex);
  } catch {
    // Not logged in, or the extension refused: the page stays logged out
  }
}

/** The connected key as an npub; as hex if the encoder can't load (the Worker accepts both). */
export async function currentNpub() {
  try {
    const { nip19 } = await import('https://cdn.jsdelivr.net/npm/nostr-tools@2/+esm');
    return nip19.npubEncode(pubkey);
  } catch {
    return pubkey;
  }
}

/** Why the connected key can't sign now, as [type, text] for showResult; null if it can. */
export function signingProblem() {
  if (!pubkey) return ['warning', 'Connect your Nostr key first (iframe or extension).'];
  if (!window.nostr) return ['error', 'window.nostr not available. Refresh the page.'];
  return null;
}
