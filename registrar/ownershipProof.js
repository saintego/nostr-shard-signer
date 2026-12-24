// Proof that the caller holds a registrant's key (#68): a one-time nonce, bound
// to (clientId, registrant), signed back as a NIP-98 event (kind 27235) for this
// very request: its `u` tag is the endpoint's URL and its `method` tag POST
// (#324). Without them, a login the registrant signed for another service (a
// media upload, which many signers sign without asking) would do as well.
// /register and /update both use it.

import { verifyEvent } from 'nostr-tools';

// nonce:{clientId}:{registrantHex}:{nonce} → JSON (CHALLENGES_KV, TTL-bound). One key
// per nonce (#145): phase 1 needs no proof, so a stranger asking for a
// challenge for the same pair mustn't replace the registrant's pending one.
const KV_PREFIX_NONCE = 'nonce:';
export const NONCE_TTL_SEC = 300; // 5 minutes
const PROOF_KIND = 27235;

// clientIds never contain colons (the worker refuses them), so the key is unambiguous.
const nonceKey = (clientId, registrantHex, nonce) =>
  `${KV_PREFIX_NONCE + clientId}:${registrantHex}:${nonce}`;

/** Issues and stores a fresh nonce for (clientId, registrant). */
export async function issueChallenge(env, clientId, registrantHex) {
  const bytes = new Uint8Array(32);
  crypto.getRandomValues(bytes);
  const nonce = Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
  await env.CHALLENGES_KV.put(
    nonceKey(clientId, registrantHex, nonce),
    JSON.stringify({ nonce, registrantHex, expiresAt: Date.now() + NONCE_TTL_SEC * 1000 }),
    { expirationTtl: NONCE_TTL_SEC }
  );
  return nonce;
}

const fail = (error, status = 400) => ({ error, status });

const tagValue = (event, name) =>
  Array.isArray(event.tags)
    ? event.tags.find((t) => Array.isArray(t) && t[0] === name)?.[1]
    : undefined;

/** An endpoint as NIP-98 names it: origin and path, without a trailing slash. */
function endpointOf(url) {
  try {
    const u = new URL(url);
    return u.origin + u.pathname.replace(/\/+$/, '');
  } catch {
    return null;
  }
}

/** Whether the event is a login for `requestUrl` (POST), not for another service (#324). */
function namesRequest(event, requestUrl) {
  const u = tagValue(event, 'u');
  const method = tagValue(event, 'method');
  const want = endpointOf(requestUrl);
  return (
    typeof u === 'string' &&
    want !== null &&
    endpointOf(u) === want &&
    typeof method === 'string' &&
    method.toUpperCase() === 'POST'
  );
}

/** Why the signed event doesn't answer `nonce` for this registrant and request; null if it does. */
function signedEventProblem(signedEvent, registrantHex, nonce, requestUrl) {
  const required = ['id', 'pubkey', 'sig', 'kind', 'content', 'created_at'];
  if (required.some((field) => !signedEvent?.[field] && signedEvent?.[field] !== 0)) {
    return fail(`signedEvent is missing required NIP-01 fields (${required.join(', ')})`);
  }
  const { pubkey, kind, content, created_at } = signedEvent;
  if (pubkey !== registrantHex)
    return fail('signedEvent is signed by another key than the npub', 403);
  if (kind !== PROOF_KIND) return fail(`signedEvent must be kind ${PROOF_KIND}`);
  const ageSec = Math.floor(Date.now() / 1000) - created_at;
  if (ageSec > NONCE_TTL_SEC || ageSec < -30) {
    return fail('signedEvent created_at is outside the acceptable time window (±5 min)');
  }
  if (content !== nonce) return fail('signedEvent content does not match the issued nonce');
  if (!namesRequest(signedEvent, requestUrl)) {
    return fail(
      `signedEvent must name this request (NIP-98): a "u" tag with ${endpointOf(requestUrl)} and a "method" tag POST`
    );
  }
  return hasValidSignature(signedEvent) ? null : fail('signedEvent signature is invalid', 403);
}

function hasValidSignature(event) {
  try {
    return verifyEvent(event);
  } catch {
    return false;
  }
}

/**
 * Checks a signed answer to the challenge for (clientId, registrant), made for
 * `requestUrl`, and consumes the nonce when it holds. Returns { ok: true } or
 * { error, status }.
 */
export async function verifyOwnershipProof(
  env,
  clientId,
  registrantHex,
  nonce,
  signedEvent,
  requestUrl
) {
  if (typeof nonce !== 'string' || !/^[0-9a-f]{64}$/.test(nonce))
    return fail('nonce does not match the issued challenge');
  const key = nonceKey(clientId, registrantHex, nonce);
  let record = null;
  try {
    record = JSON.parse((await env.CHALLENGES_KV.get(key)) ?? 'null');
  } catch (_) {}
  if (!record) return fail('No active challenge for this clientId and npub. Request a new one.');
  if (Date.now() > record.expiresAt) {
    await env.CHALLENGES_KV.delete(key);
    return fail('Challenge has expired. Request a new one.', 410);
  }
  if (nonce !== record.nonce) return fail('nonce does not match the issued challenge');

  const problem = signedEventProblem(signedEvent, registrantHex, nonce, requestUrl);
  if (problem) return problem;

  await env.CHALLENGES_KV.delete(key); // one-time use
  return { ok: true };
}

/** The registrant marker a Web3Auth project owner can add to the allowlist (#68). */
export const REGISTRANT_MARKER_SUFFIX = '.nostr-registrant.invalid';

/**
 * The npubs the project owner named as registrants: allowlist origins of the
 * form https://<npub>.nostr-registrant.invalid. Only the project owner can edit
 * the allowlist, so a marker proves the owner chose that npub.
 */
export function registrantMarkers(origins) {
  const npubs = [];
  for (const origin of origins) {
    const host = origin.replace(/^https:\/\//, '');
    if (host.endsWith(REGISTRANT_MARKER_SUFFIX)) {
      const label = host.slice(0, -REGISTRANT_MARKER_SUFFIX.length);
      if (/^npub1[02-9ac-hj-np-z]{58}$/.test(label)) npubs.push(label);
    }
  }
  return npubs;
}
