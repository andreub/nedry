// The GitHub App that starts the pushes. The owner only says yes at GitHub: its key goes from there to the hub.
import { T } from './texts.js';
import { b64, hex } from './sign.js';
import { bar, card, el, post, section, title } from './ui.js';

const PERMISSIONS = { actions: 'write', deployments: 'write', pull_requests: 'write', metadata: 'read' };
const random = (n) => crypto.getRandomValues(new Uint8Array(n));

export async function githubPage(app, { ready }) {
  const asked = new URLSearchParams(location.search), code = asked.get('code'), here = `${location.origin}/github`;
  const show = (phase, ...nodes) => { document.body.dataset.phase = phase; app.replaceChildren(bar(title(T.gitTitle)), section([], ...nodes)); };
  const form = (...before) => {
    const state = b64(random(32));
    sessionStorage.setItem('github', state);
    const manifest = { name: `nedry-push-${hex(random(4))}`, url: here, redirect_url: here, public: false, hook_attributes: { url: here, active: false }, default_permissions: PERMISSIONS, default_events: [] };
    show('make', ...before, card('', el('p', {}, T.gitWhat)), el('form', { method: 'post', action: `https://github.com/settings/apps/new?state=${state}` },
      el('input', { type: 'hidden', name: 'manifest', value: JSON.stringify(manifest) }), el('div', { class: 'actions' }, el('button', { class: 'go', type: 'submit' }, T.gitGo))));
  };
  if (code) {
    const mine = sessionStorage.getItem('github');
    history.replaceState(null, '', '/github');
    sessionStorage.removeItem('github');
    if (!mine || asked.get('state') !== mine) { if (ready) show('there', el('p', {}, T.gitThere)); else form(el('p', { class: 'status bad' }, T.gitOther)); return; }
    show('saving', el('p', { class: 'status', role: 'status' }, T.saving));
    const answer = await post('/api/v1/github/app', { code }).catch(() => null);
    if (!answer?.ok) { form(el('p', { class: 'status bad', role: 'status' }, T.gitFailed)); return; }
    const { slug } = await answer.json();
    show('ready', el('h2', {}, T.gitReady), el('p', {}, T.gitReadyNext), el('div', { class: 'actions' }, el('a', { class: 'go button', href: `https://github.com/apps/${encodeURIComponent(slug)}/installations/new` }, T.gitInstall)));
    return;
  }
  if (ready) show('there', el('p', {}, T.gitThere)); else form();
}
