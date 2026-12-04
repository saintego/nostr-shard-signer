// POST /register and POST /update: claim a clientId, change its domains.
import { finalizeEvent, nip19 } from 'nostr-tools';
import { deleteClaim, getClaim, saveClaim, saveEvent } from './claims.js';
import { getRootPrivkeyBytes, normalizeDomain, npubToHex } from './input.js';
import {
  issueChallenge,
  NONCE_TTL_SEC,
  REGISTRANT_MARKER_SUFFIX,
  registrantMarkers,
  verifyOwnershipProof,
} from './ownershipProof.js';
import { broadcastEvent } from './relays.js';
import { jsonErr, jsonOk } from './responses.js';
import { checkWeb3AuthAllowlist } from './web3authAllowlist.js';

const MAX_DOMAINS = 50; // per clientId
const MAX_CLIENT_ID_LEN = 512;

/**
 * Build and sign a kind:30078 NIP-33 event.
 * @param {Uint8Array}  rootPrivkeyBytes
 * @param {string}      clientId        — NIP-33 d-tag value
 * @param {string}      registrantHex   — hex pubkey of the domain owner (p-tag)
 * @param {string[]}    allowedDomains  — list of normalised origin strings
 */
function buildRegistryEvent(rootPrivkeyBytes, clientId, registrantHex, allowedDomains) {
  return finalizeEvent(
    {
      kind: 30078,
      created_at: Math.floor(Date.now() / 1000),
      tags: [
        ['d', clientId],
        ['p', registrantHex],
      ],
      content: JSON.stringify({ allowed_domains: allowedDomains }),
    },
    rootPrivkeyBytes
  );
}

// ── Route: POST /register (two-phase) ─────────────────────────────────────────
/**
 * Claim a clientId for an npub and a domain, with proof of the npub's key (#68).
 *
 * Phase 1: { clientId, npub, domain } → { ok, nonce, expiresIn, message }
 * Phase 2: { clientId, npub, domain, nonce, signedEvent } → the registry event
 *   (201 for a new claim, 200 when the registrant adds a domain).
 *
 * Who may claim: the current registrant (adds the domain); for an unclaimed
 * clientId, the first signed claim, unless the project owner names registrants
 * with allowlist markers (https://<npub>.nostr-registrant.invalid): then only
 * those, also over another npub's claim.
 */
export async function handleRegister(request, env) {
  let body;
  try {
    body = await request.json();
  } catch {
    return jsonErr('Request body must be valid JSON');
  }

  const { clientId, npub, domain, nonce, signedEvent } = body;

  // ── Input validation ────────────────────────────────────────────────────────
  if (!clientId || typeof clientId !== 'string' || clientId.length > MAX_CLIENT_ID_LEN) {
    return jsonErr(`clientId is required and must be a string ≤ ${MAX_CLIENT_ID_LEN} chars`);
  }
  // Disallow characters that could cause KV key collisions
  if (/[:\s]/.test(clientId)) {
    return jsonErr('clientId must not contain colons or whitespace');
  }
  const normalizedDomain = normalizeDomain(domain);
  if (!normalizedDomain) {
    return jsonErr(
      'domain must be a valid HTTPS origin for a public FQDN (e.g. https://app.example.com)'
    );
  }
  const registrantHex = npubToHex(npub);
  if (!registrantHex) return jsonErr('npub is invalid');

  const check = await checkWeb3AuthAllowlist(env, clientId, [normalizedDomain]);
  if (check.error) return check.error;
  const note = check.note;

  // ── Who may claim ───────────────────────────────────────────────────────────
  const markers = check.origins ? registrantMarkers(check.origins) : [];
  const named = markers.includes(nip19.npubEncode(registrantHex));
  const existing = await getClaim(env, clientId);
  const sameOwner = existing?.registrantHex === registrantHex;
  if (existing && !sameOwner && !named) {
    return jsonErr(
      "This clientId is already claimed by another npub. If it's your Web3Auth project, add https://<your npub>" +
        REGISTRANT_MARKER_SUFFIX +
        ' to its Allowlist URLs, then register again: that takes the claim over.',
      409
    );
  }
  if (!existing && markers.length && !named) {
    return jsonErr("This clientId's project owner named other npubs as its registrants.", 403);
  }

  // ── Phase 1: a challenge ────────────────────────────────────────────────────
  if (!nonce && !signedEvent) {
    const issued = await issueChallenge(env, clientId, registrantHex);
    return jsonOk({
      ok: true,
      nonce: issued,
      expiresIn: NONCE_TTL_SEC,
      message:
        'Sign a Nostr event (kind 27235) whose content is this nonce, then POST it back to /register.',
    });
  }

  // ── Phase 2: the proof, then the claim ──────────────────────────────────────
  const proof = await verifyOwnershipProof(env, clientId, registrantHex, nonce, signedEvent);
  if (proof.error) return jsonErr(proof.error, proof.status);
  const withNote = (data) => (note ? { ...data, note } : data);

  if (sameOwner) {
    if (existing.domains.includes(normalizedDomain)) {
      return jsonOk(withNote({ ok: true, message: 'Domain already registered for this clientId' }));
    }
    if (existing.domains.length >= MAX_DOMAINS) {
      return jsonErr(`Maximum number of domains (${MAX_DOMAINS}) reached for this clientId`);
    }
    return publishClaim(
      env,
      clientId,
      registrantHex,
      [...existing.domains, normalizedDomain],
      existing,
      200,
      withNote
    );
  }
  // A new claim, or the project owner's named registrant taking it over.
  return publishClaim(env, clientId, registrantHex, [normalizedDomain], existing, 201, withNote);
}

/** Saves the claim and publishes its registry event; restores `previous` if no relay took it. */
async function publishClaim(env, clientId, registrantHex, domains, previous, status, withNote) {
  const event = buildRegistryEvent(getRootPrivkeyBytes(env), clientId, registrantHex, domains);
  await saveClaim(env, clientId, registrantHex, domains);
  try {
    const broadcast = await broadcastEvent(env, event);
    await saveEvent(env, clientId, event);
    return jsonOk(withNote({ ok: true, event: event.id, domains, ...broadcast }), status);
  } catch (err) {
    if (previous) await saveClaim(env, clientId, previous.registrantHex, previous.domains);
    else await deleteClaim(env, clientId);
    return jsonErr(`Failed to broadcast registry event. Please retry: ${err.message}`, 502);
  }
}

// ── Route: POST /update (two-phase) ──────────────────────────────────────────
/**
 * Phase 1 — issue a challenge nonce:
 *   Body: { clientId, npub }
 *   Response: { ok, nonce, expiresIn, message }
 *
 * Phase 2 — verify and update domains:
 *   Body: { clientId, nonce, signedEvent, domains }
 *   Response: { ok, event, domains, published, total }
 *
 * signedEvent requirements:
 *   - pubkey   === registrant npub (hex)
 *   - content  === the nonce returned by Phase 1
 *   - kind     === 27235  (NIP-98 HTTP Auth)
 *   - created_at within ±5 minutes
 *   - valid Schnorr signature
 */
export async function handleUpdate(request, env) {
  let body;
  try {
    body = await request.json();
  } catch {
    return jsonErr('Request body must be valid JSON');
  }

  const { clientId, npub, domains, nonce, signedEvent } = body;

  if (!clientId || typeof clientId !== 'string') {
    return jsonErr('clientId is required');
  }

  const existing = await getClaim(env, clientId);
  if (!existing) return jsonErr('clientId not found', 404);

  // ── Phase 1: Issue challenge (no nonce / signedEvent provided) ──────────────
  if (!nonce && !signedEvent) {
    if (!npub) return jsonErr('npub is required to request a challenge');
    const registrantHex = npubToHex(npub);
    if (!registrantHex) return jsonErr('npub is invalid');
    if (existing.registrantHex !== registrantHex) {
      return jsonErr('npub does not own this clientId', 403);
    }

    const issuedNonce = await issueChallenge(env, clientId, registrantHex);

    return jsonOk({
      ok: true,
      nonce: issuedNonce,
      expiresIn: NONCE_TTL_SEC,
      message:
        'Sign a Nostr event whose content is this nonce, then POST back to /update with nonce and signedEvent.',
    });
  }

  // ── Phase 2: Verify challenge and update domains ─────────────────────────────
  if (!nonce || !signedEvent) {
    return jsonErr(
      'Both nonce and signedEvent are required to complete the update. ' +
        'POST without them first to receive a challenge nonce.'
    );
  }
  if (!Array.isArray(domains)) {
    return jsonErr('domains array is required');
  }

  // Validate domains list
  if (domains.length > MAX_DOMAINS) {
    return jsonErr(`Too many domains (max ${MAX_DOMAINS})`);
  }
  const normalizedDomains = [];
  for (const domain of domains) {
    const n = normalizeDomain(domain);
    if (!n) return jsonErr(`Invalid domain in list: ${String(domain).slice(0, 100)}`);
    normalizedDomains.push(n);
  }
  const uniqueDomains = [...new Set(normalizedDomains)];

  const { error: allowlistError, note } = await checkWeb3AuthAllowlist(
    env,
    clientId,
    uniqueDomains
  );
  if (allowlistError) return allowlistError;

  const proof = await verifyOwnershipProof(
    env,
    clientId,
    existing.registrantHex,
    nonce,
    signedEvent
  );
  if (proof.error) return jsonErr(proof.error, proof.status);

  // Publish updated NIP-33 event
  const rootPrivkey = getRootPrivkeyBytes(env);
  const event = buildRegistryEvent(rootPrivkey, clientId, existing.registrantHex, uniqueDomains);
  const broadcast = await broadcastEvent(env, event);
  await saveClaim(env, clientId, existing.registrantHex, uniqueDomains);
  await saveEvent(env, clientId, event);

  return jsonOk({
    ok: true,
    event: event.id,
    domains: uniqueDomains,
    ...broadcast,
    ...(note ? { note } : {}),
  });
}
