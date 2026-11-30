// "The list's copy didn't reach the relays" (#156): kept on this device, so the
// next global sign-in with this account writes it again. Keyed by the
// counter pubkey (root-derived, unlinkable to the user's identities).

const KEY = 'nss_copy_pending:';

export function copyPending(counterPub: string): boolean {
  try {
    return localStorage.getItem(KEY + counterPub) === '1';
  } catch {
    return false;
  }
}

export function setCopyPending(counterPub: string, pending: boolean): void {
  try {
    if (pending) localStorage.setItem(KEY + counterPub, '1');
    else localStorage.removeItem(KEY + counterPub);
  } catch {
    // storage blocked: the copy is written again after the next change
  }
}
