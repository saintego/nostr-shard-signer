/**
 * Show a message in `el`. Text only (#67): registrar answers and error messages
 * never become markup. `text` is a string, or lines shown one under the other.
 */
export function showResult(el, type, text) {
  el.style.display = 'block';
  el.className = `notice ${type}`;
  el.replaceChildren();
  (Array.isArray(text) ? text : [text]).forEach((line, i) => {
    if (i) el.appendChild(document.createElement('br'));
    el.appendChild(document.createTextNode(String(line)));
  });
}

export function escapeHtml(str) {
  return str
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}
