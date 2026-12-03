import { useEffect, useRef, useState } from 'react';
import { checkFrame, type Fit, type FrameState, nextFit } from '../lib/signerCardFit';
import { useMessages } from '../lib/useMessages';
import { nostrSignerCardMessages } from './NostrSignerCardMessages';
import './NostrSignerCard.css';

// Web3Auth's sheet ends with 24px of empty bottom padding; the panel overlaps it
// so the two read as one sheet.
const OVERLAP = 24;
const SHIFTED_CLASS = 'w3a-shifted';
const LIB_URL = 'https://github.com/saintego/nostr-shard-signer';

interface Props {
    /**
     * "extension" when the page has a NIP-07 extension (window.nostr.js can't load next to it);
     * null when there is no Nostr signer, and the panel only carries the library link.
     */
    kind: 'bunker' | 'extension' | null;
    /** Show the library link; false when the host page turned it off. */
    poweredBy: boolean;
    onClick: () => void;
    /**
     * Asks the parent to size the iframe so Web3Auth's sheet and the panel both fit; `card` is
     * the height they take up now, which the widget's shadow follows (#248).
     */
    onHeight: (height: number, card: number) => void;
    /** "Use my own signer", or in the user's own signer "Use this site's signer" (#72). */
    ownSigner?: { label: string; onClick: () => void };
}

/**
 * "Nostr signer or bunker" option and library link, shown as the bottom part of
 * Web3Auth's login sheet.
 *
 * Web3Auth draws a full-iframe overlay with its sheet anchored to the bottom.
 * We shift that overlay up by the panel's height (see `.w3a-shifted` in
 * styles.css), put the panel underneath, and request an iframe height of
 * sheet + panel. When the parent caps the height (short screens) the caption and
 * link are dropped, and if even that doesn't fit the panel is hidden and the sheet left
 * untouched, so its close button is never pushed off the top.
 */
export function NostrSignerCard({ kind, poweredBy, onClick, onHeight, ownSigner }: Props) {
    const m = useMessages(nostrSignerCardMessages);
    const panelRef = useRef<HTMLDivElement>(null);
    const fullHeightRef = useRef(0); // panel height with caption, once measured
    // The largest height asked for while this panel is open (#212): Web3Auth's
    // pages differ in height, and following each one down and up again made the
    // widget bounce. It only grows until the panel closes.
    const askedRef = useRef(0);
    const cardRef = useRef(0); // the visible height last reported
    // Whether the frame is still resizing: the fit waits until it's done (#213).
    const frameRef = useRef<FrameState>({ lastHeight: 0, stableChecks: 0 });
    const [fit, setFit] = useState<Fit>('full');

    useEffect(() => {
        // Web3Auth re-creates its sheet between pages, so poll rather than observe
        // one element.
        const timer = setInterval(() => {
            const sheet = document.querySelector('#w3a-parent-container .w3a-modal-container');
            const panel = panelRef.current;
            if (!sheet || !panel) return;
            const sheetH = sheet.getBoundingClientRect().height;
            if (!sheetH) return;
            if (fit === 'full') fullHeightRef.current = panel.offsetHeight;

            const wanted = Math.ceil(sheetH + fullHeightRef.current - OVERLAP);
            const card = Math.ceil(sheetH + (fit === 'none' ? 0 : panel.offsetHeight - OVERLAP));
            if (wanted > askedRef.current || card !== cardRef.current) {
                askedRef.current = Math.max(wanted, askedRef.current);
                cardRef.current = card;
                onHeight(askedRef.current, card);
            }

            const frame = checkFrame(frameRef.current, window.innerHeight, askedRef.current);
            frameRef.current = frame;
            const next = nextFit(fit, {
                panelHeight: panel.offsetHeight,
                fullHeight: fullHeightRef.current,
                room: window.innerHeight - sheetH + OVERLAP,
                hasSigner: !!kind,
                settled: frame.settled,
            });
            if (next !== fit) setFit(next);

            const shift = fit === 'none' ? 0 : panel.offsetHeight - OVERLAP;
            document.documentElement.style.setProperty('--w3a-shift', `${shift}px`);
        }, 150);
        return () => clearInterval(timer);
    }, [onHeight, fit, kind]);

    useEffect(() => {
        document.body.classList.add(SHIFTED_CLASS);
        return () => {
            document.body.classList.remove(SHIFTED_CLASS);
            document.documentElement.style.removeProperty('--w3a-shift');
        };
    }, []);

    return (
        <div
            ref={panelRef}
            className={`nostr-signer-panel${fit === 'compact' ? ' compact' : ''}`}
            style={{ visibility: fit === 'none' ? 'hidden' : 'visible' }}
        >
            {kind && <>
                <div className="nostr-signer-or">{m.or}</div>
                <button type="button" className="nostr-signer-btn" onClick={onClick}>
                    <span>{kind === 'extension' ? m.extension : m.bunker}</span>
                    <svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
                        <circle cx="7.5" cy="15.5" r="5.5" />
                        <path d="m21 2-9.6 9.6M15.5 7.5l3 3L22 7l-3-3" />
                    </svg>
                </button>
                <p className="nostr-signer-caption">
                    {kind === 'extension' ? m.extensionCaption : m.bunkerCaption}
                </p>
            </>}
            {ownSigner && (
                <button type="button" className="nostr-signer-own" onClick={ownSigner.onClick}>
                    {ownSigner.label}
                </button>
            )}
            {poweredBy && (
                <a className="nostr-signer-lib" href={LIB_URL} target="_blank" rel="noopener noreferrer">
                    {m.poweredBy}
                </a>
            )}
        </div>
    );
}
