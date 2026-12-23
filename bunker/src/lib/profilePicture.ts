// The profile picture in the widget (#314): which address is loaded, what shows
// without one, and when a picture that failed is tried again.

/** Wait this long before asking a host again for a picture it didn't give. */
export const RETRY_AFTER_MS = 60_000;

/** The picture's address, or null: only https, as the profile is anyone's text. */
export function pictureUrl(picture: string | undefined): string | null {
  if (!picture) return null;
  try {
    const url = new URL(picture.trim());
    return url.protocol === 'https:' ? url.href : null;
  } catch {
    return null;
  }
}

/** The first letter or digit of a name, in capitals; null when it starts with neither. */
export function initialOf(name: string | undefined): string | null {
  const first = Array.from(name?.trim() ?? '')[0];
  return first && /[\p{L}\p{N}]/u.test(first) ? first.toLocaleUpperCase() : null;
}

/** False for a while after a picture failed, so not every view of the avatar asks again. */
export const mayLoad = (failedAt: number | undefined, now: number): boolean =>
  failedAt === undefined || now - failedAt >= RETRY_AFTER_MS;
