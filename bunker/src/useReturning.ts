import { useEffect, useState } from 'react';
import { type Returning, returningMessage } from './lib/returning';

/**
 * Whether the page remembers a sign-in here, and its provider (#149): from the
 * widget's address, then the bridge's RETURNING message, which wins when a
 * restored tab reloaded the frame at a stale address (#277).
 */
export function useReturning(initial: Returning, parentOrigin: string): Returning {
  const [returning, setReturning] = useState(initial);
  useEffect(() => {
    const onMessage = (event: MessageEvent) => {
      if (!parentOrigin || event.origin !== parentOrigin || event.source !== window.parent) return;
      const next = returningMessage(event.data);
      if (next) setReturning(next);
    };
    window.addEventListener('message', onMessage);
    return () => window.removeEventListener('message', onMessage);
  }, [parentOrigin]);
  return returning;
}
