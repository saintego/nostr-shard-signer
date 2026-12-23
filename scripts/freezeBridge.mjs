// Keeps a copy of nostr-bridge.js for a release (#18), named after the version in
// npm/package.json: bridgeVersions/<version>/nostr-bridge.js, with its SRI hash in
// bridgeVersions/versions.json. The signer's origin serves it at
// /v/<version>/nostr-bridge.js (scripts/assemble-signer.sh), and
// tests/oldBridges.spec.ts runs every copy against the current signer (#20).
//
//   node scripts/freezeBridge.mjs           # add the copy (refuses to change one)
//   node scripts/freezeBridge.mjs --check   # every copy matches its hash; the version has one
import { createHash } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const root = path.join(path.dirname(fileURLToPath(import.meta.url)), '..');
const dir = path.join(root, 'bridgeVersions');
const listFile = path.join(dir, 'versions.json');
const copyOf = (version) => path.join(dir, version, 'nostr-bridge.js');
const integrityOf = (file) =>
  `sha384-${createHash('sha384').update(readFileSync(file)).digest('base64')}`;
const fail = (message) => {
  console.error(message);
  process.exit(1);
};

const { version } = JSON.parse(readFileSync(path.join(root, 'npm/package.json'), 'utf8'));
const versions = JSON.parse(readFileSync(listFile, 'utf8'));

for (const [v, { integrity }] of Object.entries(versions))
  if (!existsSync(copyOf(v)) || integrityOf(copyOf(v)) !== integrity)
    fail(`bridgeVersions/${v}/nostr-bridge.js is missing or doesn't match versions.json`);

if (process.argv.includes('--check')) {
  if (!versions[version]) fail(`No copy of the bridge for ${version}: run npm run freeze:bridge`);
  console.log(`bridgeVersions: ${Object.keys(versions).join(', ')}`);
} else {
  if (versions[version])
    fail(`${version} already has a copy, and copies never change. Bump the version first.`);
  mkdirSync(path.join(dir, version), { recursive: true });
  writeFileSync(copyOf(version), readFileSync(path.join(root, 'nostr-bridge.js')));
  versions[version] = { integrity: integrityOf(copyOf(version)), hosted: true };
  writeFileSync(listFile, `${JSON.stringify(versions, null, 2)}\n`);
  console.log(`bridgeVersions/${version}/nostr-bridge.js ${versions[version].integrity}`);
}
