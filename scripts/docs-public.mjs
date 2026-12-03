// The docs site's plain files (#133): llms.txt and llms-full.txt at its root,
// copied from the repo root (their one source) before VitePress builds.
import { copyFileSync, mkdirSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

const root = fileURLToPath(new URL('..', import.meta.url));
const pub = `${root}docs/public`;
mkdirSync(pub, { recursive: true });
for (const f of ['llms.txt', 'llms-full.txt']) copyFileSync(`${root}${f}`, `${pub}/${f}`);
console.log('docs/public: llms.txt, llms-full.txt');
