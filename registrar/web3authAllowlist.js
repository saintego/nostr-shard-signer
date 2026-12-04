// The clientId's Web3Auth allowlist: which domains its owner listed.
import { jsonErr } from './responses.js';

const DEFAULT_SIGNER_ORIGIN = 'https://signer.shardsigner.com';
// Public Web3Auth project config, including the dashboard's Allowlist URLs. The
// Web3Auth SDK reads it during init(); it is not a documented API.
const WEB3AUTH_CONFIG_URL = 'https://api.web3auth.io/signer-service/api/v2/configuration';
const WEB3AUTH_NETWORK = 'sapphire_mainnet'; // the network the signer uses

/**
 * Fetch a clientId's Web3Auth allowlist as lowercase origins.
 * Returns { status: "ok", origins } | { status: "not_found" } | { status: "unavailable", reason }.
 */
async function fetchWeb3AuthAllowlist(clientId) {
  const url = new URL(WEB3AUTH_CONFIG_URL);
  url.searchParams.set('project_id', clientId);
  url.searchParams.set('network', WEB3AUTH_NETWORK);
  try {
    const res = await fetch(url, { signal: AbortSignal.timeout(5000) });
    if (res.status === 404) return { status: 'not_found' };
    if (!res.ok) return { status: 'unavailable', reason: `HTTP ${res.status}` };
    const urls = (await res.json())?.whitelist?.urls;
    if (!Array.isArray(urls)) {
      return { status: 'unavailable', reason: 'no allowlist in response' };
    }
    const origins = [];
    for (const u of urls) {
      try {
        origins.push(new URL(u).origin.toLowerCase());
      } catch (_) {}
    }
    return { status: 'ok', origins };
  } catch (err) {
    return { status: 'unavailable', reason: err.message };
  }
}

/**
 * Check that the signer origin and every domain are on the clientId's Web3Auth
 * allowlist. Returns { error: Response } on failure; { origins: null, note }
 * when it could not be read and ALLOW_UNCHECKED is set; { origins } when the
 * check passed (the allowlist, for registrant markers).
 */
export async function checkWeb3AuthAllowlist(env, clientId, domains) {
  const allowlist = await fetchWeb3AuthAllowlist(clientId);
  if (allowlist.status === 'unavailable') {
    // Fail closed (#68): without the allowlist, anyone could add any domain.
    if (env.ALLOW_UNCHECKED !== 'true') {
      return {
        error: jsonErr(
          "Web3Auth's project settings can't be read right now (" +
            allowlist.reason +
            '); try again later. Sites already registered keep working.',
          503
        ),
      };
    }
    return {
      origins: null,
      note:
        'The Web3Auth allowlist could not be checked (' +
        allowlist.reason +
        '), so this was accepted without that check (ALLOW_UNCHECKED).',
    };
  }
  if (allowlist.status === 'not_found') {
    return {
      error: jsonErr(
        'Web3Auth has no Sapphire Mainnet project with this clientId. Copy the Client ID from the Web3Auth dashboard.',
        404
      ),
    };
  }
  const signerOrigin = (env.SIGNER_ORIGIN || DEFAULT_SIGNER_ORIGIN).toLowerCase();
  const missing = [signerOrigin, ...domains].filter((d) => !allowlist.origins.includes(d));
  if (missing.length) {
    return {
      error: jsonErr(
        'Add ' +
          missing.join(', ') +
          " to this clientId's Allowlist URLs in the Web3Auth dashboard (Project Settings → Domains), then retry.",
        403
      ),
    };
  }
  return { origins: allowlist.origins };
}
