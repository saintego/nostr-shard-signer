import type { ComponentProps } from 'react';
import type { Intent } from '../lib/siteAccount';
import type { useSharedSignIn } from '../useSharedSignIn';
import { LoginView } from './LoginView';
import { NostrSignerCard } from './NostrSignerCard';

interface Props {
  /** Web3Auth's modal is open, over the whole frame. */
  readonly connecting: boolean;
  readonly shared: boolean;
  readonly clientId: string;
  readonly nostrSigner: 'bunker' | 'extension' | null;
  readonly poweredBy: boolean;
  /** The page remembers a sign-in here ("Sign in again", #149). */
  readonly returning?: boolean;
  readonly setupError: ComponentProps<typeof LoginView>['notice'];
  readonly sharedSignIn: ReturnType<typeof useSharedSignIn>;
  readonly ownSignerLink: ComponentProps<typeof NostrSignerCard>['ownSigner'];
  readonly onConnect: (intent: Intent) => void;
  readonly onNostrSigner: () => void;
  readonly onHeight: (height: number, card: number) => void;
}

/** The Sign in button, or what goes under Web3Auth's modal once it's open. */
export function SignInView({
  connecting,
  shared,
  clientId,
  nostrSigner,
  poweredBy,
  returning,
  setupError,
  sharedSignIn,
  ownSignerLink,
  onConnect,
  onNostrSigner,
  onHeight,
}: Props) {
  // Web3Auth's modal draws its own UI over the iframe; under that sheet, offer
  // the parent page's Nostr signer (if any) and link the library (unless the
  // host page turned the link off).
  if (connecting)
    return (
      <NostrSignerCard
        kind={nostrSigner}
        poweredBy={poweredBy}
        onClick={onNostrSigner}
        onHeight={onHeight}
        ownSigner={ownSignerLink}
      />
    );
  const shortcut = shared ? sharedSignIn.shortcut : undefined; // "Continue with Google" (#149)
  return (
    <LoginView
      onConnect={() => onConnect('sign-in')}
      onSignUp={!shared && clientId ? () => onConnect('sign-up') : undefined}
      notice={setupError}
      again={returning}
      onProvider={shortcut ? () => sharedSignIn.startWith(shortcut) : undefined}
      provider={shortcut}
    />
  );
}
