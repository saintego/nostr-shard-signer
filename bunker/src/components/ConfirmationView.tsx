import { needsTopLevelPrompt } from '../lib/approval';
import type { PendingConfirmation } from '../types';
import type { useConfirmations } from '../useConfirmations';
import { ConfirmView } from './ConfirmView';
import { EvolustrPromptView } from './EvolustrPromptView';
import { GroupBatchView } from './GroupBatchView';
import { GroupQuestionView } from './GroupQuestionView';
import { ReviewInPopupView } from './ReviewInPopupView';

interface Props {
  pending: PendingConfirmation;
  confirmations: ReturnType<typeof useConfirmations>;
  origin: string;
  ownPubkey?: string;
  /** Sensitive prompts go to the signer's own window (#62, #90). */
  inWindow: boolean;
}

/** The prompt at the head of the queue, in the view it needs. */
export function ConfirmationView({ pending, confirmations, origin, ownPubkey, inWindow }: Props) {
  const sensitive = pending.evolustr
    ? pending.evolustr.kind === 'appKey'
    : // Permission groups (#272) decide where their questions go; otherwise
      // "Don't ask again" lasts, so the page mustn't be able to cover it.
      (pending.popup ??
      (!!pending.remember || needsTopLevelPrompt(pending.method, pending.params)));
  if (inWindow && sensitive)
    return (
      <ReviewInPopupView
        key={pending.seq}
        origin={origin}
        waiting={pending.waiting}
        onReview={confirmations.handleReviewInPopup}
        onReject={confirmations.handleRejectHead}
        error={confirmations.popupError}
      />
    );
  if (pending.evolustr)
    return (
      <EvolustrPromptView
        key={pending.seq}
        prompt={pending.evolustr}
        origin={origin}
        waiting={pending.waiting}
        onAnswer={confirmations.handleEvolustrAnswer}
      />
    );
  const { target, question } = pending;
  if (target && question && pending.also?.length)
    return (
      <GroupBatchView
        key={pending.seq}
        questions={[{ target, question }, ...pending.also]}
        origin={origin}
        waiting={pending.waiting}
        onAnswer={(answers) => confirmations.handleJoinedAnswer(answers)}
      />
    );
  if (target && question)
    return (
      <GroupQuestionView
        key={pending.seq}
        confirmation={{ ...pending, target, question }}
        origin={origin}
        onAnswer={confirmations.handleGroupAnswer}
      />
    );
  return (
    <ConfirmView
      key={pending.seq}
      confirmation={pending}
      origin={origin}
      {...(ownPubkey ? { ownPubkey } : {})}
      onApprove={confirmations.handleApprove}
      onReject={confirmations.handleReject}
      onStopAsking={() => confirmations.handleGroupAnswer('stop')}
      onAllowGroup={() => confirmations.handleGroupAnswer('allow')}
    />
  );
}
