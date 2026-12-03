import { defineConfig } from 'vitepress';

// The documentation site (#133): https://docs.shardsigner.com, and the same build
// as an nsite. Static, from this repo, no third-party scripts (the site
// shares cookie scope with the signer at signer.shardsigner.com). Pages for
// developers include regions of README.md and llms-full.txt, so each text has
// one source; the pages for users are written here.
export default defineConfig({
  title: 'Shard Signer',
  description: 'Sign in with Google, Apple or X for Nostr apps: one script tag, a real Nostr key.',
  lang: 'en',
  // Root on both docs.shardsigner.com and the nsite gateway.
  base: '/',
  // Plain .html links: nsite gateways serve files as published, without rewrites.
  cleanUrls: false,
  lastUpdated: false,
  // README and llms-full.txt link to repository files and anchors that aren't pages.
  ignoreDeadLinks: true,
  head: [['meta', { name: 'referrer', content: 'strict-origin-when-cross-origin' }]],
  markdown: {
    // Images from other sites (the README's "Deploy with Vercel" button)
    // become plain links here: the docs load nothing from other sites (#133).
    config(md) {
      const image = md.renderer.rules.image;
      md.renderer.rules.image = (tokens, idx, options, env, self) => {
        const token = tokens[idx];
        const src = token?.attrGet('src') ?? '';
        if (/^(https?:)?\/\//.test(src)) {
          const alt = md.utils.escapeHtml(token?.content || src);
          return `<span class="external-image">${alt}</span>`;
        }
        return image
          ? image(tokens, idx, options, env, self)
          : self.renderToken(tokens, idx, options);
      };
    },
  },
  themeConfig: {
    nav: [
      { text: 'Guide', link: '/guide/getting-started.html' },
      { text: 'For users', link: '/users/what-is-it.html' },
      { text: 'Reference', link: '/reference/how-it-works.html' },
      { text: 'Changelog', link: '/reference/changelog.html' },
    ],
    sidebar: [
      {
        text: 'Guide',
        items: [
          { text: 'Getting started', link: '/guide/getting-started.html' },
          { text: 'Shared sign-in', link: '/guide/shared-sign-in.html' },
          { text: 'Your own Web3Auth project', link: '/guide/own-project.html' },
          { text: 'Options and API', link: '/guide/api.html' },
          { text: 'Errors and fixes', link: '/guide/errors.html' },
          { text: 'Self-hosting', link: '/guide/self-hosting.html' },
        ],
      },
      {
        text: 'For users',
        items: [
          { text: 'What this is', link: '/users/what-is-it.html' },
          { text: 'Who can access your keys', link: '/users/who-can-access.html' },
          { text: 'Back up and restore', link: '/users/backup.html' },
          { text: 'Move your keys to another signer', link: '/users/move-keys.html' },
          { text: 'Safari and iPhone', link: '/users/safari.html' },
        ],
      },
      {
        text: 'Reference',
        items: [
          { text: 'How it works', link: '/reference/how-it-works.html' },
          { text: 'Security model', link: '/reference/security.html' },
          { text: 'FAQ', link: '/reference/faq.html' },
          { text: 'Communication protocol', link: '/reference/protocol.html' },
          { text: 'Registrar API', link: '/reference/registrar.html' },
          { text: 'Changelog', link: '/reference/changelog.html' },
          { text: 'llms.txt (for AI agents)', link: '/llms.txt', target: '_self' },
        ],
      },
    ],
    search: { provider: 'local' },
    socialLinks: [{ icon: 'github', link: 'https://github.com/saintego/nostr-shard-signer' }],
    editLink: {
      pattern: 'https://github.com/saintego/nostr-shard-signer/edit/main/docs/:path',
      text: 'Edit this page',
    },
    footer: {
      message:
        'MIT licensed. The signer runs at signer.shardsigner.com; this site never holds keys.',
    },
  },
});
