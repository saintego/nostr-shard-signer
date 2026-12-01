// How much of the "Nostr signer or bunker" card fits under Web3Auth's sheet
// (NostrSignerCard.tsx), decided only once the frame has settled (#213). While
// the frame still grows toward the height the card asked for (the bridge
// animates it), there's briefly too little room: deciding then switched the
// card to compact and back to full, and each switch moved Web3Auth's sheet.

export type Fit = 'full' | 'compact' | 'none';

/** Checks with an unchanged frame height that count as settled (150 ms apart). */
export const STABLE_CHECKS = 3;

export interface FrameState {
  /** The frame's height at the last check. */
  readonly lastHeight: number;
  /** Checks in a row where it didn't change. */
  readonly stableChecks: number;
}

/** The frame's state after a check; `settled` once it's done resizing. */
export function checkFrame(
  prev: FrameState,
  height: number,
  asked: number
): FrameState & { readonly settled: boolean } {
  const stableChecks = height === prev.lastHeight ? prev.stableChecks + 1 : 0;
  // Settled: it got what the card asked for, or it stopped changing (the page
  // caps it, or the bridge is done).
  return {
    lastHeight: height,
    stableChecks,
    settled: height >= asked - 1 || stableChecks >= STABLE_CHECKS,
  };
}

/**
 * The card's next fit. `panelHeight`: as shown now; `fullHeight`: with caption;
 * `room`: what the frame leaves under the sheet. Without a signer button,
 * compact would leave an empty strip, so it goes straight to none.
 */
export function nextFit(
  fit: Fit,
  o: {
    readonly panelHeight: number;
    readonly fullHeight: number;
    readonly room: number;
    readonly hasSigner: boolean;
    readonly settled: boolean;
  }
): Fit {
  if (!o.settled) return fit;
  if (fit === 'full' && o.panelHeight > o.room) return o.hasSigner ? 'compact' : 'none';
  if (fit === 'compact' && o.panelHeight > o.room) return 'none';
  if (fit !== 'full' && o.fullHeight <= o.room) return 'full';
  return fit;
}
