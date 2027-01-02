// The GitHub App of the keeper. The owner only says yes at GitHub: its key goes from there to the keeper.
import { T } from './texts.js';
import { b64, hex } from './sign.js';
import { bar, card, el, post, section, title } from './ui.js';

const PERMISSIONS = { administration: 'write', pull_requests: 'write', contents: 'read', metadata: 'read', checks: 'read', statuses: 'read', actions: 'read' };
// GitHub shows it as the author of what Nedry does there, so it says where that comes from. At most 34 characters, and nobody else may have it.
const proposed = (hosts) => (hosts.length === 1 ? `nedry-${hosts[0]}-agents`.slice(0, 34) : `nedry-agents-${hex(random(4))}`);
const random = (n) => crypto.getRandomValues(new Uint8Array(n));

export async function githubPage(app, { app: slug, hosts }) {
  const asked = new URLSearchParams(location.search), code = asked.get('code'), here = `${location.origin}/github`;
  const show = (phase, ...nodes) => { document.body.dataset.phase = phase; app.replaceChildren(bar(title(T.gitTitle)), section([], ...nodes)); };
  const install = (name) => el('div', { class: 'actions' }, el('a', { class: 'go button', href: `https://github.com/apps/${encodeURIComponent(name)}/installations/new` }, T.gitInstall));
  const there = () => show('there', el('p', {}, T.gitThere), install(slug));
  const form = (...before) => {
    const state = b64(random(32));
    sessionStorage.setItem('github', state);
    const manifest = { name: proposed(hosts), url: here, redirect_url: here, public: false, hook_attributes: { url: here, active: false }, default_permissions: PERMISSIONS, default_events: [] };
    show('make', ...before, card('', el('p', {}, T.gitWhat), el('p', {}, T.gitName)), el('form', { method: 'post', action: `https://github.com/settings/apps/new?state=${state}` },
      el('input', { type: 'hidden', name: 'manifest', value: JSON.stringify(manifest) }), el('div', { class: 'actions' }, el('button', { class: 'go', type: 'submit' }, T.gitGo))));
  };
  if (code) {
    const mine = sessionStorage.getItem('github');
    history.replaceState(null, '', '/github');
    sessionStorage.removeItem('github');
    if (!mine || asked.get('state') !== mine) { if (slug) there(); else form(el('p', { class: 'status bad' }, T.gitOther)); return; }
    show('saving', el('p', { class: 'status', role: 'status' }, T.saving));
    const answer = await post('/api/v1/github/app', { code }).catch(() => null);
    if (!answer?.ok) { form(el('p', { class: 'status bad', role: 'status' }, T.gitFailed)); return; }
    show('ready', el('h2', {}, T.gitReady), el('p', {}, T.gitReadyNext), install((await answer.json()).slug));
    return;
  }
  if (slug) there(); else form();
}
