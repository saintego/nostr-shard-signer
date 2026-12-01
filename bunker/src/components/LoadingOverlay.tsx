import './LoadingOverlay.css';

/**
 * A spinner. On the button (first load, the sign-in window open), or on a card
 * between sign-in steps (#212), at whatever size the widget has then.
 */
export function LoadingOverlay({ onCard = false }: { onCard?: boolean }) {
    return (
        <div id="loading-overlay" className={onCard ? 'loading-on-card np-card' : undefined}>
            <div className="spinner" />
        </div>
    );
}
