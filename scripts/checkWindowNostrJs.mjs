// The window.nostr.js that the bridge loads (WNJ_SRC) has the hash the bridge
// expects (WNJ_INTEGRITY), as jsDelivr serves it now (#326).
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';

const bridge = readFileSync(new URL('../nostr-bridge.js', import.meta.url), 'utf8');
const src = bridge.match(/WNJ_SRC = '([^']+)'/)?.[1];
const expected = bridge.match(/WNJ_INTEGRITY = '([^']+)'/)?.[1];
if (!src || !expected) throw new Error('WNJ_SRC or WNJ_INTEGRITY not found in nostr-bridge.js');

const response = await fetch(src);
if (!response.ok) throw new Error(`${src}: HTTP ${response.status}`);
// Its symbols (», ⤫) are garbled otherwise, on pages without a charset.
if (!/charset=utf-8/i.test(response.headers.get('content-type') ?? ''))
  throw new Error(`${src}: not declared as UTF-8`);
const body = Buffer.from(await response.arrayBuffer());
const found = `sha384-${createHash('sha384').update(body).digest('base64')}`;
if (found !== expected) throw new Error(`${src}\n  has    ${found}\n  expect ${expected}`);
console.log(`${src} matches ${expected}`);
