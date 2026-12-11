let csrfToken = '';
let scriptsCache = [];
let currentKeyScript = '';

const $ = selector => document.querySelector(selector);
const esc = value => String(value ?? '').replace(/[&<>"']/g, char => ({
  '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'
}[char]));
const fmt = value => value ? new Date(value).toLocaleString() : '—';

async function api(url, options = {}) {
  const headers = { ...(options.headers || {}) };
  if (options.body && !(options.body instanceof FormData)) headers['Content-Type'] = 'application/json';
  if (['POST', 'PUT', 'DELETE', 'PATCH'].includes((options.method || 'GET').toUpperCase())) headers['x-csrf-token'] = csrfToken;
  const response = await fetch(url, { ...options, headers });
  const data = response.headers.get('content-type')?.includes('application/json') ? await response.json() : null;
  if (response.status === 401) location.href = '/login';
  if (!response.ok) throw new Error(data?.error || 'Request failed.');
  return data;
}
function toast(message) {
  const el = $('#toast'); el.textContent = message; el.classList.add('show');
  setTimeout(() => el.classList.remove('show'), 2600);
}
function openDialog(id) { document.getElementById(id).showModal(); }
function closeDialog(id) { document.getElementById(id).close(); }

async function loadAll() {
  const [scripts, logs] = await Promise.all([api('/api/scripts'), api('/api/logs')]);
  scriptsCache = scripts;
  $('#stat-scripts').textContent = scripts.length;
  $('#stat-active').textContent = scripts.filter(s => s.status === 'active').length;
  $('#stat-keys').textContent = scripts.reduce((sum, s) => sum + Number(s.active_keys), 0);
  $('#stat-logs').textContent = logs.length;
  renderScripts(scripts);
  renderLogs(logs);
}
function renderScripts(items) {
  const host = $('#script-list');
  if (!items.length) { host.innerHTML = '<div class="empty">No scripts yet. Create your first script.</div>'; return; }
  host.innerHTML = items.map(s => `
    <article class="script-row">
      <div class="script-icon">⌘</div>
      <div class="script-info"><strong>${esc(s.title)}</strong><span>/${esc(s.id)} · Updated ${esc(fmt(s.updated_at))}</span></div>
      <span class="status ${s.status}">${s.status}</span>
      <span class="key-count">${Number(s.active_keys)} keys</span>
      <div class="row-actions">
        <button class="button tiny ghost" data-action="keys" data-id="${esc(s.id)}">Keys</button>
        <button class="button tiny ghost" data-action="edit" data-id="${esc(s.id)}">Edit</button>
        <button class="button tiny ghost" data-action="lock" data-id="${esc(s.id)}" data-locked="${s.status === 'locked'}">${s.status === 'locked' ? 'Unlock' : 'Lock'}</button>
        <button class="button tiny danger" data-action="delete" data-id="${esc(s.id)}">Delete</button>
      </div>
    </article>`).join('');
}
function renderLogs(logs) {
  $('#logs-body').innerHTML = logs.length ? logs.map(log => `
    <tr><td>${esc(fmt(log.created_at))}</td><td>${esc(log.script_id)}</td><td>${esc(log.ip)}</td>
    <td><code>${esc(log.key_hint || '—')}</code></td><td><span class="status ${log.status}">${esc(log.status)}</span></td>
    <td>${esc(log.reason)}</td><td class="ua">${esc(log.user_agent)}</td></tr>`).join('')
    : '<tr><td colspan="7" class="empty">No access activity yet.</td></tr>';
}
function resetScriptForm() {
  $('#script-form').dataset.mode = 'create';
  $('#script-id').disabled = false;
  $('#script-id').value = ''; $('#script-title').value = ''; $('#script-content').value = '';
  $('#script-dialog-title').textContent = 'Create script'; $('#script-error').textContent = '';
}
$('#new-script').addEventListener('click', () => { resetScriptForm(); openDialog('script-dialog'); });
$('#script-list').addEventListener('click', async event => {
  const button = event.target.closest('button[data-action]'); if (!button) return;
  const { action, id } = button.dataset;
  try {
    if (action === 'edit') {
      const script = await api(`/api/scripts/${encodeURIComponent(id)}`);
      $('#script-form').dataset.mode = 'edit'; $('#script-form').dataset.id = id;
      $('#script-id').value = script.id; $('#script-id').disabled = true;
      $('#script-title').value = script.title; $('#script-content').value = script.content;
      $('#script-dialog-title').textContent = `Edit · ${script.id}`; $('#script-error').textContent = '';
      openDialog('script-dialog');
    }
    if (action === 'delete' && confirm(`Delete script "${id}" and all its keys?`)) {
      await api(`/api/scripts/${encodeURIComponent(id)}`, { method: 'DELETE' }); toast('Script deleted.'); await loadAll();
    }
    if (action === 'lock') {
      await api(`/api/scripts/${encodeURIComponent(id)}/lock`, {
        method: 'POST', body: JSON.stringify({ locked: button.dataset.locked !== 'true' })
      });
      toast('Script status updated.'); await loadAll();
    }
    if (action === 'keys') await showKeys(id);
  } catch (error) { toast(error.message); }
});
$('#script-form').addEventListener('submit', async event => {
  event.preventDefault();
  const mode = event.currentTarget.dataset.mode;
  const payload = JSON.stringify({ title: $('#script-title').value, content: $('#script-content').value, id: $('#script-id').value });
  try {
    if (mode === 'edit') await api(`/api/scripts/${encodeURIComponent(event.currentTarget.dataset.id)}`, { method: 'PUT', body: payload });
    else await api('/api/scripts', { method: 'POST', body: payload });
    closeDialog('script-dialog'); toast('Script saved.'); await loadAll();
  } catch (error) { $('#script-error').textContent = error.message; }
});
async function showKeys(id) {
  currentKeyScript = id; $('#keys-script-name').textContent = id;
  $('#new-key-result').classList.add('hidden'); $('#new-key-result').textContent = '';
  $('#key-label').value = ''; $('#key-max-uses').value = ''; $('#key-expiry').value = '';
  await refreshKeys(); openDialog('keys-dialog');
}
async function refreshKeys() {
  const keys = await api(`/api/scripts/${encodeURIComponent(currentKeyScript)}/keys`);
  $('#key-list').innerHTML = keys.length ? keys.map(k => `
    <div class="key-row"><div><strong>${esc(k.label || 'Unlabelled key')}</strong>
    <span>${k.uses}${k.max_uses ? ` / ${k.max_uses}` : ' uses'} · ${k.expires_at ? `Expires ${esc(fmt(k.expires_at))}` : 'No expiry'}</span></div>
    <span class="status ${k.revoked ? 'locked' : 'active'}">${k.revoked ? 'revoked' : 'active'}</span>
    ${k.revoked ? '' : `<button class="button tiny danger" data-revoke="${k.id}">Revoke</button>`}
    <button class="button tiny ghost" data-delete-key="${k.id}">Delete</button></div>`).join('')
    : '<div class="empty">No keys generated for this script.</div>';
}
$('#key-form').addEventListener('submit', async event => {
  event.preventDefault();
  try {
    const data = await api(`/api/scripts/${encodeURIComponent(currentKeyScript)}/keys`, {
      method: 'POST',
      body: JSON.stringify({
        label: $('#key-label').value,
        maxUses: $('#key-max-uses').value,
        expiresAt: $('#key-expiry').value ? new Date($('#key-expiry').value).toISOString() : ''
      })
    });
    const result = $('#new-key-result');
    result.classList.remove('hidden');
    result.innerHTML = `<strong>Copy this key now — it will not be shown again.</strong><input readonly value="${esc(data.key)}"><input readonly value="${esc(data.rawUrl)}"><button class="button primary" id="copy-link" type="button">Copy raw link</button>`;
    $('#copy-link').addEventListener('click', async () => {
      await navigator.clipboard.writeText(data.rawUrl); toast('Raw link copied.');
    });
    await refreshKeys(); toast('Key created.');
  } catch (error) { toast(error.message); }
});
$('#key-list').addEventListener('click', async event => {
  const revoke = event.target.closest('[data-revoke]');
  const del = event.target.closest('[data-delete-key]');
  try {
    if (revoke && confirm('Revoke this key immediately?')) await api(`/api/keys/${revoke.dataset.revoke}/revoke`, { method: 'POST', body: '{}' });
    if (del && confirm('Permanently delete this key?')) await api(`/api/keys/${del.dataset.deleteKey}`, { method: 'DELETE' });
    await refreshKeys(); await loadAll();
  } catch (error) { toast(error.message); }
});
document.querySelectorAll('[data-close]').forEach(button => button.addEventListener('click', () => closeDialog(button.dataset.close)));
$('#refresh').addEventListener('click', () => loadAll().catch(e => toast(e.message)));
$('#logout').addEventListener('click', async () => {
  try { await api('/logout', { method: 'POST', body: '{}' }); location.href = '/login'; }
  catch (error) { toast(error.message); }
});

(async () => {
  try { const session = await api('/api/session'); csrfToken = session.csrfToken; await loadAll(); }
  catch (error) { toast(error.message); }
})();
