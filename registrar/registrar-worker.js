/**
 * registrar-worker.js
 *
 * Cloudflare Worker — NIP-33 Root Pubkey Registry
 *
 * Securely binds Web3Auth clientIds to authorized domains and publishes
 * the binding as a NIP-33 (kind:30078) event signed by the server's root keypair.
 *
 * Required Cloudflare bindings (set via wrangler.toml + `wrangler secret put`):
 *   ROOT_PRIVATE_KEY_HEX  — root private key: 64-char hex OR bech32 nsec (secret, never in code)
 *   REGISTRY_KV           — KV namespace for clientId → domain claims
 *   CHALLENGES_KV         — KV namespace for one-time ownership challenges
 *   RELAY_URLS            — comma-separated relay WebSocket URLs (env var)
 *   SIGNER_ORIGIN         — optional; origin of the signer iframe that must be on each
 *                           clientId's Web3Auth allowlist (default https://signer.shardsigner.com, #60)
 *
 * Endpoints:
 *   GET  /pubkey    — return root pubkey hex + configured relay URLs (public, no auth)
 *   GET  /health    — report of the last registry sync (public, no auth)
 *   POST /register   — claim a new clientId → domain binding
 *   POST /update     — two-phase: (1) issue challenge nonce, (2) verify and update domains
 *   POST /sync       — run the registry sync now (at most once per SYNC_COOLDOWN_SEC)
 *
 * Registry sync (daily cron, see wrangler.toml, or POST /sync):
 *   Relays don't sync with each other and may lose data, so every published
 *   registry event is also kept in REGISTRY_KV (event:{clientId}). The sync
 *   reads all relays, keeps the newest event per clientId, backfills KV, and
 *   re-sends the stored signed event to every relay that lacks it.
 *
 * Security model:
 *   - /register and /update only accept domains that are, together with the
 *     signer origin, on the clientId's Web3Auth allowlist (which only the
 *     Web3Auth project owner can edit). If Web3Auth's config endpoint can't be
 *     read, they refuse with 503 (#68). Emergency switch: ALLOW_UNCHECKED="true"
 *     accepts them without that check and says so in `note`.
 *   - /register and /update both require proof of the npub's key: a signed
 *     one-time nonce, NIP-98 style (ownershipProof.js, #68).
 *   - The first signed claim of a clientId wins, unless the project owner names
 *     registrants in its allowlist (https://<npub>.nostr-registrant.invalid):
 *     then only those npubs may claim it, also over an existing claim.
 *   - Nonces are one-time-use and expire after 5 minutes.
 *   - All domain inputs are normalised to their HTTPS origin to prevent bypass via path tricks.
 */

import { getPublicKey } from 'nostr-tools';
import { getRootPrivkeyBytes } from './input.js';
import { handleRegister, handleUpdate } from './registration.js';
import { handleHealth, handleSync, syncRegistry } from './registrySync.js';
import { getRelayUrls } from './relays.js';
import { cors204, jsonErr } from './responses.js';

/**
 * Return the root pubkey (derived from ROOT_PRIVATE_KEY_HEX) and the configured
 * relay URLs so clients can query Nostr directly without hardcoding anything.
 */
function handlePubkey(env) {
  const pubkey = getPublicKey(getRootPrivkeyBytes(env));
  const relays = getRelayUrls(env);
  return new Response(JSON.stringify({ pubkey, relays }), {
    headers: {
      'Content-Type': 'application/json',
      'Access-Control-Allow-Origin': '*',
    },
  });
}

export default {
  async fetch(request, env, _ctx) {
    // CORS preflight
    if (request.method === 'OPTIONS') return cors204();

    const url = new URL(request.url);

    // GET /pubkey is the only public read endpoint — no auth required
    if (request.method === 'GET' && url.pathname === '/pubkey') {
      if (!env.ROOT_PRIVATE_KEY_HEX) {
        return jsonErr('Worker misconfiguration: ROOT_PRIVATE_KEY_HEX secret is not set', 500);
      }
      return handlePubkey(env);
    }

    if (request.method === 'GET' && url.pathname === '/health') {
      if (!env.REGISTRY_KV) {
        return jsonErr('Worker misconfiguration: REGISTRY_KV binding is missing', 500);
      }
      return handleHealth(env);
    }

    if (request.method !== 'POST') {
      return jsonErr('Method not allowed — use POST', 405);
    }

    // Validate that required bindings/secrets are configured
    if (!env.ROOT_PRIVATE_KEY_HEX) {
      return jsonErr('Worker misconfiguration: ROOT_PRIVATE_KEY_HEX secret is not set', 500);
    }
    if (!env.REGISTRY_KV) {
      return jsonErr('Worker misconfiguration: REGISTRY_KV binding is missing', 500);
    }
    if (!env.CHALLENGES_KV) {
      return jsonErr('Worker misconfiguration: CHALLENGES_KV binding is missing', 500);
    }

    try {
      switch (url.pathname) {
        case '/register':
          return await handleRegister(request, env);
        case '/update':
          return await handleUpdate(request, env);
        case '/sync':
          return await handleSync(env);
        default:
          return jsonErr('Not found', 404);
      }
    } catch (err) {
      // Unexpected internal errors — log but don't leak stack traces to clients
      console.error('Registrar unhandled error:', err);
      return jsonErr('Internal server error', 500);
    }
  },

  // Daily registry sync; schedule in wrangler.toml [triggers].
  async scheduled(_controller, env, ctx) {
    ctx.waitUntil(syncRegistry(env));
  },
};
