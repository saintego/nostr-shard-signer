import type { GroupAskReason } from './lib/groupRule';
import type { GrantTarget } from './lib/groups';
import type { RememberRequest } from './lib/remember';

export interface UserProfile {
  name?: string;
  picture?: string;
  about?: string;
  lud16?: string;
}

export interface KeyInfo {
  publicKeyHex: string;
  nsecStr: string;
  npubStr: string;
}

/**
 * A prompt from the Evolustr Signer API (src/lib/evolustr.ts). `setup` says
 * what allowing an app also needs: nothing, the user's choice between their
 * login and a passkey (OAuth), or a new passkey.
 */
export type EvolustrPrompt =
  | {
      kind: 'appKey';
      appId: string;
      setup: 'none' | 'choose' | 'passkey';
      /** Shared sign-in: the signer's operator, not the site, runs the Web3Auth project (#66). */
      shared?: boolean;
    }
  | { kind: 'enrollPasskey' }
  | { kind: 'gesture'; reason: 'unlock' | 'enrollPasskey' | 'retry' | 'popup' };

/** The user's answer to an Evolustr prompt. */
export type EvolustrAnswer = 'allow' | 'allow-sk' | 'allow-passkey' | 'deny';

export interface PendingConfirmation {
  method: string;
  params: string[];
  /** Set for Evolustr prompts, which have their own view. */
  evolustr?: EvolustrPrompt;
  /** Set when the prompt offers "don't ask again" (#252, #257). */
  remember?: RememberRequest;
  /** The identity asked (#272: answers are kept per identity). */
  pubkey?: string;
  /** The request's group (#272): set to Ask, or asked about with `question`. */
  target?: GrantTarget;
  /** A question for the group: Allow, Ask each time or Deny (#272). */
  question?: GroupQuestion;
  /** A group the app declared (#286): no request waits on it; asked only with another. */
  declared?: boolean;
  /** Questions for other groups shown with this one (#285). */
  also?: readonly JoinedQuestion[];
  /** Why the request asks on its own whatever the settings say (#272 section 4). */
  reason?: GroupAskReason;
  /** Data the user encrypted to themselves: the kind of the event it holds (#299). */
  inside?: number;
  /** Shown in the signer's popup, where the page can't cover it (#62). */
  popup?: boolean;
  /** Refused several times in a row: the main button is "Stop asking this site" (#272 C). */
  stopAsking?: boolean;
  /** How many more confirmations wait behind this one. */
  waiting?: number;
  /** Counts prompts, so each one mounts fresh (its click guard starts over, #62). */
  seq?: number;
}

/** A question for another group, shown with the head of the queue (#285). */
export interface JoinedQuestion {
  readonly target: GrantTarget;
  readonly question: GroupQuestion;
}

/** A question for a group (#272). The page supplies none of its text. */
export interface GroupQuestion {
  /**
   * The account's own site, asked again because another site now uses the
   * identity: "This account is now also used on B. Keep letting A…?"
   */
  readonly reconfirm: boolean;
  /** Other sites that use the identity (hosts). */
  readonly otherSites: readonly string[];
  /** Other sites that may read the identity's private chats ("Site A can also read these chats"). */
  readonly alsoReading: readonly string[];
  /**
   * Chats, Marmot or sync on a site that isn't trusted: with other groups, the
   * row has no default, the user picks Allow or Deny (#285, #295).
   */
  readonly choose?: boolean;
}

export type ViewName =
  | 'loading'
  | 'login'
  | 'connecting'
  /** The global sign-in window is open (#80): a button-sized spinner, no Web3Auth sheet. */
  | 'signing-in'
  /** Between sign-in steps (#212): a spinner on a card, at the widget's current size. */
  | 'working'
  | 'avatar'
  | 'profile'
  | 'export'
  | 'confirm'
  | 'error';

export type ButtonSize = 'standard' | 'large_social_grid';

export interface RegistryContent {
  allowed_domains?: string[];
}
