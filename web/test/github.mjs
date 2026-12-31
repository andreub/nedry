// A pretend GitHub for the tests of the page that gives access. It remembers what it was told in `now()`, and only takes the right
// credential for each thing.
import assert from 'node:assert/strict';
import { verify } from 'node:crypto';

let g;
export const now = () => g;
export const start = (more) => { g = { exists: true, installed: true, private: true, files: {}, keys: [], rules: [], calls: [], fail: {}, ...more }; };
export const github = (publicKey) => async (url, { method, headers, body }) => {
  const path = url.slice('https://api.github.com'.length), said = body ? JSON.parse(body) : null, token = headers.Authorization?.slice(7);
  assert(url.startsWith('https://api.github.com/'));
  g.calls.push(`${method} ${path}`);
  const answer = (status, value) => new Response(status === 204 ? null : JSON.stringify(value ?? { message: 'no' }), { status });
  if (g.fail[`${method} ${path}`]) return answer(...g.fail[`${method} ${path}`]);
  if (path === '/app-manifests/the-code/conversions') { assert.equal(token, undefined); return answer(201, g.app); }
  const repo = '/repos/example/web', file = /^\/repos\/example\/web\/contents\/(.*)$/.exec(path)?.[1];
  if (path.startsWith('/app/') || path.endsWith('/installation')) {
    const [head, claims, sig] = token.split('.');
    assert(verify('sha256', Buffer.from(`${head}.${claims}`), publicKey, Buffer.from(sig, 'base64url')));
    assert.equal(JSON.parse(Buffer.from(claims, 'base64url')).iss, '9');
    if (path.startsWith('/app/')) { assert.equal(path, '/app/installations/5/access_tokens'); return answer(201, { token: said.repositories ? 'one' : 'maker' }); }
    return g.installed ? answer(200, { id: 5, account: { type: 'User' } }) : answer(404);
  }
  if (path === '/user/repos') { assert.equal(token, 'maker'); if (g.exists) return answer(422); assert(said.private && said.auto_init); g.exists = true; if (g.cut) { g.cut = false; throw new Error('cut'); } return answer(201, {}); }
  assert.equal(token, 'one');
  if (path === repo) return g.exists ? answer(200, { private: g.private }) : answer(404);
  if (path === `${repo}/contents/.github/workflows`) { const names = Object.keys(g.files); return names.length ? answer(200, names.map((p) => ({ type: 'file', path: p, name: p.split('/').at(-1) }))) : answer(404); }
  if (file && method === 'GET') return g.files[file] ? answer(200, { sha: 's', content: Buffer.from(g.files[file]).toString('base64').replace(/.{60}/g, '$&\n') }) : answer(404);
  if (file) { assert.equal(file, '.github/workflows/nedry.yml'); assert.equal(said.sha, g.files[file] && 's'); g.files[file] = Buffer.from(said.content, 'base64').toString(); return answer(200, {}); }
  if (path === `${repo}/actions/permissions/workflow`) { assert.deepEqual(said, { default_workflow_permissions: 'read', can_approve_pull_request_reviews: false }); return answer(204); }
  if (path.startsWith(`${repo}/rulesets`)) { if (method === 'GET') return answer(200, g.rules); g.rules.push(said); return answer(201, {}); }
  if (path.startsWith(`${repo}/keys`)) { if (method === 'GET') { const page = Number(/&page=(\d+)$/.exec(path)[1]); return answer(200, g.keys.slice(page * 100 - 100, page * 100)); } if (method === 'DELETE') { g.keys = g.keys.filter((k) => `${repo}/keys/${k.id}` !== path); return answer(204); } if (g.keys.some((k) => k.key === said.key.split(' ').slice(0, 2).join(' '))) return answer(422); assert.equal(said.read_only, true); const id = g.keys.length + 1; g.after?.(); g.keys.push({ ...said, id, key: said.key.split(' ').slice(0, 2).join(' ') }); if (g.cutKey) { g.cutKey = false; throw new Error('cut'); } return answer(201, { id }); }
  if (path === '/installation/token') return answer(204);
  throw new Error(`not expected: ${method} ${path}`);
};
