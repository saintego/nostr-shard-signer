// Light or dark (#168). The tokens switch with a `dark` class on the root
// (@nostr-post/ui), which also sets `color-scheme: dark`.
//
// - The widget is a frame on the page: it is dark only when the bridge says
//   so (`theme=` in its address, then THEME messages); without it (an older
//   bridge) it stays light. Its document keeps `color-scheme: normal` even
//   when dark (the `in-frame` class, theme.css), like the frame element the
//   bridge styles: if the two differed, Chrome would paint an opaque backdrop
//   behind the widget. Only the colours change.
// - The signer's own windows (sign-in, prompts, its tab, /restore) are
//   top-level: they follow the system setting, color-scheme included.

export type Theme = 'light' | 'dark';

/** A theme from a URL parameter or a message; null for anything else. */
export const parseTheme = (value: unknown): Theme | null =>
  value === 'light' || value === 'dark' ? value : null;

/** The page's theme message to the widget, validated. */
export const themeMessage = (data: unknown): Theme | null =>
  data !== null && typeof data === 'object' && (data as { type?: unknown }).type === 'THEME'
    ? parseTheme((data as { theme?: unknown }).theme)
    : null;

export function setTheme(theme: Theme, root: HTMLElement = document.documentElement): void {
  root.classList.toggle('dark', theme === 'dark');
}

export const currentTheme = (root: HTMLElement = document.documentElement): Theme =>
  root.classList.contains('dark') ? 'dark' : 'light';

const DARK_QUERY = '(prefers-color-scheme: dark)';

const darkQuery = () => (typeof matchMedia === 'function' ? matchMedia(DARK_QUERY) : null);

/**
 * Web3Auth's panel follows `prefers-color-scheme`, also while it's open (#248). In the widget the
 * page decides, so that one query answers with the widget's theme. Returns what tells its
 * listeners that the theme changed.
 */
function answerDarkQuery(root: HTMLElement): () => void {
  const system = window.matchMedia.bind(window);
  const query = Object.defineProperty(
    Object.assign(new EventTarget(), { media: DARK_QUERY, onchange: null }),
    'matches',
    { get: () => currentTheme(root) === 'dark' }
  ) as unknown as MediaQueryList;
  window.matchMedia = (media) => (media === DARK_QUERY ? query : system(media));
  return () => void query.dispatchEvent(new Event('change'));
}

/** Top-level windows: the system setting, now and when it changes. */
export function followSystem(root: HTMLElement = document.documentElement): void {
  const query = darkQuery();
  setTheme(query?.matches ? 'dark' : 'light', root);
  query?.addEventListener('change', (e) => setTheme(e.matches ? 'dark' : 'light', root));
}

/**
 * The widget: the theme the bridge passed, then its THEME messages, only from
 * the embedding page.
 */
export function followPage(
  initial: string | null,
  parentOrigin: string,
  root: HTMLElement = document.documentElement
): void {
  root.classList.add('in-frame');
  setTheme(parseTheme(initial) ?? 'light', root);
  const changed = answerDarkQuery(root);
  window.addEventListener('message', (event) => {
    if (!parentOrigin || event.origin !== parentOrigin || event.source !== window.parent) return;
    const theme = themeMessage(event.data);
    if (!theme) return;
    setTheme(theme, root);
    changed();
  });
}
