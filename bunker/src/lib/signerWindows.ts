// The signer's own windows this widget opened (sign-in and accounts, prompts,
// passkeys), so the page can't open the panel behind one (#221). One counts from
// the click that opens it until it answers: a browser may leave it open after
// that. Not the signer's tab: the user keeps it open next to the site (#90).

const windows = new Set<Window>();

/** Counts a window just opened or asked again; null (blocked by the browser) is ignored. */
export function trackSignerWindow(w: Window | null): Window | null {
  if (w) windows.add(w);
  return w;
}

/** The window answered, or was closed. */
export const signerWindowDone = (w: Window): void => void windows.delete(w);

export function signerWindowOpen(): boolean {
  for (const w of windows) if (w.closed) windows.delete(w);
  return windows.size > 0;
}
