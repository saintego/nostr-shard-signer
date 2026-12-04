// The Register and Update tabs' forms.
import { currentNpub, signingProblem } from './account.js';
import { showResult } from './dom.js';
import { signedPost } from './registrar.js';

const byId = (id) => document.getElementById(id);

/** Send a form to the registrar: the button shows `busyLabel`, `result` the steps and the answer. */
async function submit({ btn, busyLabel, result, path, body, firstStep, failed, success }) {
  const problem = signingProblem();
  if (problem) {
    showResult(result, ...problem);
    return;
  }
  const npub = await currentNpub();
  const label = btn.textContent;
  btn.disabled = true;
  btn.textContent = busyLabel;
  if (firstStep) showResult(result, 'info', firstStep);
  try {
    const { ok, data } = await signedPost(path, { ...body, npub }, (step) =>
      showResult(result, 'info', step)
    );
    if (ok) showResult(result, 'success', [...success(data), ...noteLines(data)]);
    else showResult(result, 'error', data.error || failed);
  } catch (e) {
    showResult(result, 'error', `Network error: ${e.message}`);
  } finally {
    btn.disabled = false;
    btn.textContent = label;
  }
}

const noteLines = (data) => (data.note ? [`Note: ${data.note}`] : []);

function register() {
  const result = byId('result-register');
  const clientId = byId('reg-client-id').value.trim();
  const domain = byId('reg-domain').value.trim();
  if (!clientId || !domain) {
    showResult(result, 'warning', 'Client ID and domain are both required.');
    return;
  }
  return submit({
    btn: byId('btn-register'),
    busyLabel: 'Registering…',
    result,
    path: '/register',
    body: { clientId, domain },
    firstStep: 'Asking the registrar for a challenge…',
    failed: 'Registration failed.',
    success: (data) => [
      `✓ Registered! Event ID: ${data.event}`,
      `Published to ${data.published}/${data.total} relays.`,
    ],
  });
}

function update() {
  const result = byId('result-update');
  const clientId = byId('upd-client-id').value.trim();
  const domains = [...byId('domain-list').querySelectorAll('input[type=url]')]
    .map((input) => input.value.trim())
    .filter(Boolean);
  if (!clientId) {
    showResult(result, 'warning', 'Client ID is required.');
    return;
  }
  if (domains.length === 0) {
    showResult(result, 'warning', 'Add at least one domain.');
    return;
  }
  return submit({
    btn: byId('btn-update'),
    busyLabel: 'Signing…',
    result,
    path: '/update',
    body: { clientId, domains },
    failed: 'Update failed.',
    success: (data) => [
      `✓ Domains updated! Event ID: ${data.event}`,
      `Domains: ${data.domains.join(', ')}`,
    ],
  });
}

/** The Update tab's list of domains: it always keeps one row. */
function wireDomainList() {
  const list = byId('domain-list');
  const wireRemove = (row) => {
    row.querySelector('.remove-domain').onclick = () => {
      if (list.children.length > 1) row.remove();
    };
  };
  for (const row of list.children) wireRemove(row);
  byId('btn-add-domain').onclick = () => {
    const row = list.firstElementChild.cloneNode(true);
    row.querySelector('input').value = '';
    wireRemove(row);
    list.appendChild(row);
  };
}

export function wireForms() {
  byId('btn-register').onclick = register;
  byId('btn-update').onclick = update;
  wireDomainList();
}
