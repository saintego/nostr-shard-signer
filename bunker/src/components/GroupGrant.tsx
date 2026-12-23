import type { GrantRow } from '../lib/grantsModel';
import { type GroupMessages, groupMessages } from '../lib/groupMessages';
import {
  groupState,
  hasOwn,
  levelsOf,
  PARTS,
  type PartGroup,
  partState,
  type Shown,
} from '../lib/groupParts';
import type { Access, GrantKey, Level } from '../lib/groups';
import { format } from '../lib/i18n';
import { useMessages } from '../lib/useMessages';
import { grantsSettingMessages } from './GrantsSettingMessages';
import { PanelButton } from './PanelButton';

const ACCESS: readonly Access[] = ['allow', 'ask', 'deny'];

/** Groups where a site may replace what it wrote, but never what other apps wrote. */
const OTHERS_DATA: ReadonlySet<PartGroup> = new Set(['posting', 'lists', 'profile']);

interface Props {
  readonly group: PartGroup;
  readonly rows: ReadonlyMap<GrantKey, GrantRow>;
  readonly now: number;
  /** The site's host, for the text. */
  readonly site: string;
  /** What Not set does now on this site (grantsModel.accessVerdict). */
  readonly unsetEffect: 'ask' | 'learn' | 'sign';
  /** Allow is offered here; otherwise only in the popup's question (#272 B). */
  readonly allowHere: boolean;
  /** The app declared this group and hasn't used it (#286). */
  readonly declaredUnused: boolean;
  readonly unpacked: boolean;
  readonly onUnpack: (open: boolean) => void;
  /** The whole group: every level, parts' own settings cleared. null: Not set. */
  readonly onGroup: (access: Access | null) => void;
  /** One part at one level. null: back to the group's setting. */
  readonly onPart: (level: Level, part: string, access: Access | null) => void;
}

const partName = (m: GroupMessages, group: PartGroup, part: string) =>
  m[`part:${group}:${part}` as keyof GroupMessages] ?? part;

/**
 * One group in Settings (#295): one Allow / Ask / Deny for the whole group,
 * none pressed and "Mixed" when its kinds differ. "Each kind" unpacks it into
 * its parts, each with the same choices.
 */
export function GroupGrant(p: Props) {
  const m = useMessages(grantsSettingMessages);
  const gm = useMessages(groupMessages);
  const state = groupState(p.rows, p.group, p.now);
  const name = gm[p.group];
  const shownName = (s: Shown | 'mixed') =>
    s === 'mixed' ? m.byKind : s === 'unset' ? m.unset : gm[s];

  const choices = (
    label: string,
    current: Shown | 'mixed',
    pick: (a: Access) => void,
    key: string
  ) => (
    <fieldset className="str-segmented" aria-label={label} key={key}>
      {ACCESS.filter((a) => a !== 'allow' || p.allowHere || current === 'allow').map((a) => (
        <PanelButton
          key={a}
          type="button"
          className="str-segment"
          aria-pressed={current === a}
          onClick={() => pick(a)}
        >
          {m[a]}
        </PanelButton>
      ))}
    </fieldset>
  );

  const levels = levelsOf(p.group);
  const mixedList = levels
    .map((l) => `${gm[l]}: ${shownName(groupState(p.rows, p.group, p.now, l))}`)
    .join(' · ');
  const unsetText =
    p.unsetEffect === 'sign'
      ? format(m.siteOnly, { site: p.site })
      : p.unsetEffect === 'learn'
        ? format(m.notSetLearning, { site: p.site })
        : m.notSet;

  return (
    <div className="grant-group" data-group={p.group}>
      <div className="grant-choice">
        <h5 className="grant-name">{name}</h5>
        {choices(name, state, (a) => p.onGroup(state === a ? null : a), 'group')}
      </div>
      {state === 'mixed' && (
        <p className="str-hint">
          <span className="str-badge">{m.mixed}</span> {format(m.mixedHint, { list: mixedList })}
        </p>
      )}
      {state === 'unset' && <p className="str-hint">{unsetText}</p>}
      {!p.allowHere && <p className="str-hint">{format(m.allowInPrompt, { site: p.site })}</p>}
      {p.declaredUnused && <p className="str-hint">{format(m.declaredUnused, { site: p.site })}</p>}
      {OTHERS_DATA.has(p.group) && (
        <div className="grant-choice grant-part">
          <span className="grant-level">{m.othersData}</span>
          <fieldset className="str-segmented" aria-label={m.othersData} disabled>
            {ACCESS.map((a) => (
              <button key={a} type="button" className="str-segment" aria-pressed={a === 'ask'}>
                {m[a]}
              </button>
            ))}
          </fieldset>
          <span className="str-hint">{m.alwaysAsks}</span>
        </div>
      )}
      <button
        type="button"
        className="str-button str-text str-small grant-unpack"
        aria-expanded={p.unpacked}
        onClick={() => p.onUnpack(!p.unpacked)}
      >
        {m.eachKind}
      </button>
      {p.unpacked &&
        PARTS[p.group].flatMap(({ part, levels: partLevels }) =>
          partLevels.map((level) => {
            const label =
              partLevels.length > 1
                ? `${partName(gm, p.group, part)}: ${gm[level].toLowerCase()}`
                : partName(gm, p.group, part);
            const current = partState(p.rows, p.group, level, part, p.now);
            const own = hasOwn(p.rows, p.group, level, part, p.now);
            return (
              <div className="grant-choice grant-part" key={`${level}:${part}`}>
                <span className="grant-level">{label}</span>
                {choices(
                  label,
                  current,
                  (a) => {
                    if (current !== a) p.onPart(level, part, a);
                    else if (own) p.onPart(level, part, null); // back to the group's
                  },
                  'part'
                )}
              </div>
            );
          })
        )}
    </div>
  );
}
