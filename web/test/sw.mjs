// The service worker with a pretend browser: what was not shown is told with the next push.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import vm from 'node:vm';

const cache = new Map(), shown = [], on = {};
let answers, showFails = false;
const box = { match: async (k) => cache.has(k) ? { text: async () => cache.get(k) } : undefined, put: async (k, v) => cache.set(k, await v.text()) };
const self = {
  navigator: { language: 'en' }, addEventListener: (name, f) => { on[name] = f; }, clients: {},
  registration: {
    getNotifications: async () => [],
    showNotification: async (title, { tag }) => { if (showFails && tag !== 'pending') throw new Error(); shown.push(title); },
  },
};
const fetch = async (path) => { const body = answers[path]; if (!body) throw new Error('offline'); return { ok: true, json: async () => body }; };
vm.runInNewContext(readFileSync(new URL('../src/sw.js', import.meta.url), 'utf8'), { self, fetch, caches: { open: async () => box }, Response, AbortSignal, Date });
const push = async () => { shown.length = 0; let work; on.push({ waitUntil: (p) => { work = p; } }); await work; return [...shown]; };

const event = (id) => ({ id, at: 1, what: 'passkey-created', name: 'phone', from: 'phone' });
const hub = (news, joining = []) => ({ '/api/v1/news': news, '/api/v1/joining': joining, '/api/v1/pending': [] });
answers = hub([event('1')]);
assert.deepEqual(await push(), ['Nothing is waiting'], 'the first time, nothing old is told');

// Equal in everything but the id.
answers = hub([event('2'), event('1')]);
assert.deepEqual(await push(), ['phone: passkey created']);
assert.deepEqual(await push(), ['Nothing is waiting'], 'only once');

answers = { ...hub([event('3'), event('2')], [{ id: 'a', host: 'web' }]), '/api/v1/pending': undefined };
assert.deepEqual(await push(), ['There is something new']);
answers['/api/v1/pending'] = [];
showFails = true;
assert.deepEqual(await push(), ['There is something new']);
showFails = false;
assert.deepEqual(await push(), ['Add web?', 'phone: passkey created'], 'what failed is told now');
assert.deepEqual(await push(), ['Add web?'], 'a push always shows something');
console.log('sw: all good');
