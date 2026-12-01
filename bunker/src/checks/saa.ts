// SAA: the Storage Access API in the widget's position (#75 day 10, #149).
// Safari keeps a third-party frame's localStorage and IndexedDB only until it
// quits. Question: after the user used the frame's site top-level and allowed
// storage access from a click in the frame, what survives a quit?
//   - a cookie set by the frame (first-party once access is granted);
//   - the frame's localStorage, if access makes it unpartitioned;
//   - the storage handle (requestStorageAccess({ localStorage, indexedDB }),
//     where the browser has it).
// Steps: 1. the tab (first-party use), 2. "Ask for storage access" in the
// frame, 3. quit the browser, reopen this page, click the button again.

import { Report, age, button, crossFrame, h, originPicker, otherOrigin, pageUrl } from './ui';

const KEY = 'checks_saa_created';
const COOKIE = 'checks_saa';

const cookieValue = (): string | null =>
    document.cookie.split('; ').find(c => c.startsWith(`${COOKIE}=`))?.slice(COOKIE.length + 1) ?? null;

function readAll(r: Report, label: string, store: Storage | null) {
    try {
        const v = store?.getItem(KEY);
        if (v) r.pass(`${label}: kept for ${age(Date.now() - Number(v))}`);
        else r.info(`${label}: empty`);
    } catch (e) { r.info(`${label}: ${(e as Error).message}`); }
}

type Handle = { localStorage?: Storage; indexedDB?: IDBFactory };

async function ask(r: Report): Promise<void> {
    const doc = document as Document & {
        requestStorageAccess(types?: { localStorage?: boolean; indexedDB?: boolean }): Promise<Handle | undefined>;
    };
    let handle: Handle | undefined;
    try {
        // The handle form (unpartitioned localStorage/IndexedDB) where it exists…
        handle = await doc.requestStorageAccess({ localStorage: true, indexedDB: true });
        r.info(`requestStorageAccess({ localStorage, indexedDB }): granted${handle?.localStorage ? ', with a storage handle' : ', no storage handle'}`);
    } catch (e) {
        // …else plain access (cookies).
        try {
            await doc.requestStorageAccess();
            r.info(`requestStorageAccess(): granted (handle form: ${(e as Error).name})`);
        } catch (e2) {
            r.fail(`requestStorageAccess(): refused (${(e2 as Error).name}: ${(e2 as Error).message})`);
            return;
        }
    }
    r.info(`hasStorageAccess() now: ${await document.hasStorageAccess()}`);
    // Read what survived, after access, then write what's missing.
    const c = cookieValue();
    if (c) r.pass(`Cookie: kept for ${age(Date.now() - Number(c))}`);
    else {
        document.cookie = `${COOKIE}=${Date.now()}; Max-Age=31536000; Path=/; SameSite=None; Secure`;
        r.info(`Cookie: ${cookieValue() ? 'written' : 'NOT written (blocked)'}`);
    }
    readAll(r, 'localStorage after access', localStorage);
    if (handle?.localStorage) readAll(r, 'Handle localStorage', handle.localStorage);
    try {
        if (!localStorage.getItem(KEY)) localStorage.setItem(KEY, String(Date.now()));
        if (handle?.localStorage && !handle.localStorage.getItem(KEY)) handle.localStorage.setItem(KEY, String(Date.now()));
    } catch (e) { r.info(`write: ${(e as Error).message}`); }
    r.info('Now quit the browser completely, reopen it, open the same page, and click the button again.');
}

export function frameSaa(r: Report): HTMLElement {
    void (async () => {
        r.info(`${location.origin} as iframe in ${location.ancestorOrigins?.[0] ?? document.referrer}`);
        if ('hasStorageAccess' in document) r.info(`hasStorageAccess() before the click: ${await document.hasStorageAccess()}`);
        else r.info('No Storage Access API in this browser');
        readAll(r, 'localStorage before the click (partitioned)', localStorage);
        r.info(`Cookie before the click: ${cookieValue() ? 'present' : 'none visible'}`);
    })();
    return h('div', {}, button('Ask for storage access', () => void ask(r)));
}

export function tabSaa(r: Report): HTMLElement {
    r.info(`${location.origin} opened top-level: this counts as using this site (Safari needs it before it allows storage access in a frame).`);
    return h('div', {},
        h('p', {}, 'Click the button below, then close this tab and go back to the first page.'),
        button('I used this site', () => r.pass('Clicked at top level')),
    );
}

export function hostSaa(r: Report): HTMLElement {
    const box = h('div');
    const mount = () => box.replaceChildren(crossFrame('SAA', otherOrigin(), 'storage-access *'));
    mount();
    r.info(`${location.origin} as top-level page; the frame is ${otherOrigin()}`);
    return h('div', {},
        h('ol', {},
            h('li', {}, 'Open ', h('a', { href: pageUrl(otherOrigin(), { c: 'SAA', role: 'tab' }), target: '_blank', textContent: 'the frame’s site in a tab' }), ', click “I used this site”, close that tab.'),
            h('li', {}, 'In the dashed frame below, click “Ask for storage access” and allow it if asked. Copy the frame’s report.'),
            h('li', {}, 'Quit the browser completely (Safari: ⌘Q), reopen it, open this page again, click the button in the frame again, and copy the report.'),
        ),
        originPicker(mount),
        box,
    );
}
