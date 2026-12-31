// What this page does at GitHub, with the key of its App, and nothing else does: it gives access to a repository, or creates one.
import { b64, hex, join, sha256, unb64 } from '../src/sign.js';
import { MOST, rulesOf, settingsOf, workflow } from './gate.js';

const API = 'https://api.github.com', text = new TextEncoder();
const FILE = '.github/workflows/nedry.yml';
/** What the App may do. `workflows` and `contents` are for the gate, `administration` for the keys, the rules and new repositories. */
export const PERMISSIONS = { administration: 'write', contents: 'write', workflows: 'write', metadata: 'read' };

/** `code` says to the person what happened, and what to do. */
export class Stop extends Error {
  constructor(code, detail) { super(code); this.code = code; this.detail = detail; }
}

const base64 = (bytes) => { const s = b64(bytes).replace(/-/g, '+').replace(/_/g, '/'); return s + '='.repeat((4 - (s.length % 4)) % 4); };
const unbase64 = (s) => new TextDecoder().decode(unb64(s.replace(/\s/g, '').replace(/=+$/, '')));

/** GitHub gives the key as PKCS#1, and the browser only takes PKCS#8: the same with a header before it. */
export function pkcs8(pem) {
  const der = unb64(pem.replace(/-----[A-Z ]+-----|\s/g, '').replace(/=+$/, ''));
  if (pem.includes('BEGIN PRIVATE KEY')) return der;
  const long = (tag, body) => join(new Uint8Array([tag, 0x82, body.length >> 8, body.length & 255]), body);
  const rsa = new Uint8Array([2, 1, 0, 48, 13, 6, 9, 42, 134, 72, 134, 247, 13, 1, 1, 1, 5, 0]);
  return long(0x30, join(rsa, long(0x04, der)));
}

/** Good for some minutes, and only to ask for tokens. */
async function badge({ id, pem }) {
  const alg = { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, now = Math.floor(Date.now() / 1000);
  const key = await crypto.subtle.importKey('pkcs8', pkcs8(pem), alg, false, ['sign']);
  const part = (o) => b64(text.encode(JSON.stringify(o)));
  const said = `${part({ alg: 'RS256', typ: 'JWT' })}.${part({ iat: now - 60, exp: now + 300, iss: String(id) })}`;
  return `${said}.${b64(await crypto.subtle.sign(alg, key, text.encode(said)))}`;
}

async function call(token, method, path, body) {
  let answer;
  try {
    answer = await fetch(API + path, { method, cache: 'no-store', credentials: 'omit', referrerPolicy: 'no-referrer', body: body && JSON.stringify(body),
      headers: { Accept: 'application/vnd.github+json', 'X-GitHub-Api-Version': '2022-11-28', ...(token ? { Authorization: `Bearer ${token}` } : {}), ...(body ? { 'Content-Type': 'application/json' } : {}) } });
  } catch { throw new Stop('offline'); }
  return { status: answer.status, body: await answer.json().catch(() => null) };
}
function need({ status, body }, what, ...good) {
  if (!good.includes(status)) throw new Stop('github', `${what}: ${status} ${body?.message ?? ''}`.trim());
  return body;
}

/** The last step of making the App: GitHub came back with a code, that is good once. */
export async function appFrom(code) {
  const { id, slug, pem, owner } = need(await call(null, 'POST', `/app-manifests/${encodeURIComponent(code)}/conversions`), 'app', 201);
  return { id, slug, pem, owner: owner.login };
}

export const installPage = (app) => `https://github.com/apps/${encodeURIComponent(app.slug)}/installations/new`;

/** A token for one repository, or for making one. */
async function token(app, card, installation, wants) {
  return need(await call(card, 'POST', `/app/installations/${installation}/access_tokens`, wants), 'token', 201).token;
}

/** Workflows that take a permission to write by themselves. If one runs code of a branch, that code could change the main one. */
async function writers(key, at) {
  const list = await call(key, 'GET', `${at}/contents/.github/workflows`);
  if (list.status === 404) return [];
  const files = need(list, 'workflows', 200).filter((f) => f.type === 'file' && /\.ya?ml$/.test(f.name) && f.path !== FILE);
  const found = await Promise.all(files.map(async (f) => {
    const said = unbase64(need(await call(key, 'GET', `${at}/contents/${f.path.split('/').map(encodeURIComponent).join('/')}`), f.name, 200).content);
    // With the comments and without them: a `#` may be part of a name, and a comment may be between the two words.
    return [said.replace(/^[ \t]*#.*$/gm, ''), said.replace(/#.*$/gm, '')].some((s) => /\bcontents['"]?\s*:\s*['"]?write\b|\bwrite-all\b/.test(s)) ? f.name : null;
  }));
  return found.filter(Boolean);
}

/**
 * Sets a repository up for what `access` says. `host` is what this page learned from the terminal of that host. Doing it again
 * changes nothing that is right already. `sure` is what the person said yes to after the first try, and `made` a repository
 * that this same request created before something failed. `peers` are the keys of every host of the same hub that this page knows,
 * for the rules that the repository has already. `until` is when the host stops waiting, and `lost` that an earlier try did not
 * hear whether the repository was created. `attempt` is told before the read key goes to GitHub, and `adding` says that an earlier
 * try got that far.
 */
export async function give(app, host, access, { sure = false, made = () => {}, already = false, lost = false, adding = false, attempt = () => {}, until = Infinity, peers = host.keys, say = () => {} } = {}) {
  const [owner, name] = access.repo.replace(/^github:/, '').split('/'), at = `/repos/${encodeURIComponent(owner)}/${encodeURIComponent(name)}`;
  const rules = rulesOf(settingsOf(access.gate), host.keys);
  const card = await badge(app);
  // Before each change: after that moment the host keeps nothing, so nothing new is made for it.
  const still = () => { if (Date.now() / 1000 >= until) throw new Stop('late'); };

  say('repository');
  const where = await call(card, 'GET', access.create && !already ? `/users/${encodeURIComponent(owner)}/installation` : `${at}/installation`);
  if (where.status === 404) throw new Stop('install', installPage(app));
  const { id: installation, account } = need(where, 'installation', 200);
  if (access.create && !already) {
    const maker = await token(app, card, installation, { permissions: { administration: 'write' } });
    const to = account.type === 'Organization' ? `/orgs/${encodeURIComponent(owner)}/repos` : '/user/repos';
    // With a first commit, because the gate needs a main branch.
    still();
    const answer = await call(maker, 'POST', to, { name, private: true, auto_init: true }).catch(() => { throw new Stop('lost'); });
    // After an answer that was lost, it may be the new one or one of before: the person says which.
    if (answer.status === 422) throw new Stop(lost ? 'maybe' : 'exists');
    need(answer, 'new repository', 201);
    made();
  }
  const key = await token(app, card, installation, { repositories: [name], permissions: PERMISSIONS });
  const wanted = access.read_key.split(' ').slice(0, 2).join(' ');
  const same = async () => {
    for (let page = 1; ; page++) {
      const some = need(await call(key, 'GET', `${at}/keys?per_page=100&page=${page}`), 'keys', 200), found = some.find((k) => k.key === wanted);
      if (found || some.length < 100) return found;
    }
  };
  let added = null;
  // The same, once the read key may be there: the host threw the other half away, and this one would be there for nobody.
  const soon = async () => {
    try { still(); } catch (e) {
      if (!adding) throw e;
      const mine = added ?? await same().catch(() => { throw new Stop('stays', access.key_title); });
      if (mine && ![204, 404].includes((await call(key, 'DELETE', `${at}/keys/${mine.id}`).catch(() => ({}))).status)) throw new Stop('stays', access.key_title);
      throw e;
    }
  };
  if (adding) await soon();
  const repo = need(await call(key, 'GET', at), 'repository', 200);
  if (repo.archived) throw new Stop('archived');

  const others = await writers(key, at);
  if (others.length && !sure) throw new Stop('writers', others);

  say('gate');
  const old = await call(key, 'GET', `${at}/contents/${FILE}`), before = old.status === 404 ? null : unbase64(need(old, 'gate', 200).content);
  const kept = before && settingsOf(before);
  // Of another hub, or not of Nedry: it is not for this page to say which one is right.
  const mine = settingsOf(await workflow(rules, [], host.hub));
  if (before && kept?.origin_sha256 !== mine.origin_sha256) throw new Stop('othergate');
  const content = await workflow(rules, before ? rulesOf(kept, peers) : [], host.hub);
  if (settingsOf(content).rules.length > MOST) throw new Stop('full');
  await soon();
  if (content !== before) {
    const put = await call(key, 'PUT', `${at}/contents/${FILE}`, { message: 'Nedry: pushes that the owner approves', content: base64(text.encode(content)), ...(before ? { sha: old.body.sha } : {}) });
    if (put.status === 409 || (put.status === 422 && /rule|protect/i.test(put.body?.message ?? ''))) throw new Stop('protected');
    need(put, 'gate', 200, 201);
  }
  // A workflow that does not say what it needs can only read, and none approves a pull request.
  need(await call(key, 'PUT', `${at}/actions/permissions/workflow`, { default_workflow_permissions: 'read', can_approve_pull_request_reviews: false }), 'workflows', 204);
  if (!repo.private) await protect(key, at, app);

  // The last one, so nobody reads before the rest is right.
  say('key');
  const there = await same();
  if (!there) {
    await soon();
    attempt(); adding = true;
    const answer = await call(key, 'POST', `${at}/keys`, { title: access.key_title, key: access.read_key, read_only: true });
    if (answer.status === 422) throw new Stop('key');
    added = need(answer, 'key', 201);
  } else if (!there.read_only) throw new Stop('key');
  await soon();
  call(key, 'DELETE', '/installation/token').catch(() => {});
}

/** GitHub itself keeps the main branch of a public repository. For a private one it needs a paid plan. */
async function protect(key, at, app) {
  const rules = need(await call(key, 'GET', `${at}/rulesets?per_page=100`), 'rules', 200);
  if (rules.some((r) => r.name === 'nedry')) return;
  need(await call(key, 'POST', `${at}/rulesets`, {
    name: 'nedry', target: 'branch', enforcement: 'active',
    // The owner, as always, and this App for the next version of the gate.
    bypass_actors: [{ actor_id: 5, actor_type: 'RepositoryRole', bypass_mode: 'always' }, { actor_id: app.id, actor_type: 'Integration', bypass_mode: 'always' }],
    conditions: { ref_name: { include: ['~DEFAULT_BRANCH'], exclude: [] } },
    rules: [{ type: 'deletion' }, { type: 'non_fast_forward' }, { type: 'pull_request', parameters: { required_approving_review_count: 0, dismiss_stale_reviews_on_push: false, require_code_owner_review: false, require_last_push_approval: false, required_review_thread_resolution: false } }],
  }), 'rules', 201);
}

export const manifest = (page, name) => ({ name, url: page, redirect_url: page, public: false, hook_attributes: { url: page, active: false }, default_permissions: PERMISSIONS, default_events: [] });
export const stateFor = async (secret) => hex(await sha256(text.encode(secret)));
