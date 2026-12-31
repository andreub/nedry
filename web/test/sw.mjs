// The service worker with a pretend browser: what was not shown is told with the next push, and what was answered goes away.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import vm from 'node:vm';

const cache = new Map(), on = {};
// `shown` is what the last event showed, and `there` what the person can see now.
let answers, showFails = false, loses = false, shown = [], there = [], timers = [];
const box = { match: async (k) => cache.has(k) ? { text: async () => cache.get(k) } : undefined, put: async (k, v) => cache.set(k, await v.text()), delete: async (k) => cache.delete(k) };
const self = {
  navigator: { language: 'en' }, addEventListener: (name, f) => { on[name] = f; }, clients: {},
  registration: {
    getNotifications: async ({ tag }) => there.filter((n) => n.tag === tag),
    // Like some phones, it does not replace the one with the same tag.
    showNotification: async (title, { body, tag, renotify, silent }) => {
      if (showFails && tag !== 'pending') throw new Error();
      assert.ok(!(renotify && silent));
      const one = { title, body, tag, close: () => { there = there.filter((n) => n !== one); } };
      if (!loses || tag !== 'news') there.push(one);
      shown.push(silent ? `(${title})` : title);
    },
  },
};
let slow;
const fetch = async (path) => { const body = answers[path]; if (path.endsWith('waiting')) await slow; if (!body) throw new Error('offline'); return { ok: true, json: async () => body }; };
const setTimeout = (f) => { timers.push(f); return f; }, clearTimeout = (f) => { timers = timers.filter((t) => t !== f); };
vm.runInNewContext(readFileSync(new URL('../src/sw.js', import.meta.url), 'utf8'), { self, fetch, setTimeout, clearTimeout, caches: { open: async () => box }, Response, AbortSignal, Date });
const event = async (name, more) => { shown = []; let work; on[name]({ waitUntil: (p) => { work = p; }, ...more }); await work; return shown; };
/** What a push shows. Between parentheses, without a sound. */
const push = () => event('push');
const tidy = () => event('message', { data: 'tidy' });
const later = async () => { const all = timers; timers = []; for (const f of all) await f(); };
const visible = () => there.map((n) => n.title);

const change = (id) => ({ id, at: 1, what: 'passkey-created', name: 'phone', from: 'phone' });
const hub = (news, joining = []) => ({ '/api/v1/news': news, '/api/v1/joining': joining, '/api/v1/waiting': [] });
const wait = (...list) => { answers['/api/v1/waiting'] = list.map(([id, host]) => ({ id, host })); };
answers = hub([change('1')]);
assert.deepEqual(await push(), ['(Already handled)'], 'the first time, nothing old is told');

// Equal in everything but the id.
answers = hub([change('2'), change('1')]);
assert.deepEqual(await push(), ['phone: passkey created']);
assert.deepEqual(await push(), ['(Already handled)'], 'only once');

answers = { ...hub([change('3'), change('2')], [{ id: 'a', host: 'web' }]), '/api/v1/waiting': undefined };
assert.deepEqual(await push(), ['There is something new']);
await tidy();
assert.ok(visible().includes('There is something new'), 'without an answer of the hub, nothing is removed');
wait();
await tidy();
assert.ok(visible().includes('There is something new'), 'nobody was told the news yet');
showFails = true;
assert.deepEqual(await push(), ['There is something new']);
showFails = false;
assert.deepEqual(await push(), ['Add web?', 'phone: passkey created'], 'what failed is told now');
assert.ok(!visible().includes('There is something new'));
assert.deepEqual(await push(), ['(Add web?)'], 'a push always shows something');

// The browser says that it showed the news and does not keep them: the next push tells them again, but not every push.
answers = hub([change('4'), change('3')]);
loses = true;
there = [];
assert.deepEqual(await push(), ['phone: passkey created']);
loses = false;
assert.deepEqual(await push(), ['phone: passkey created'], 'it was lost');
assert.ok(visible().includes('phone: passkey created'));
assert.deepEqual(await push(), ['(Already handled)']);
answers = hub([change('5'), change('4')]);
loses = true;
there = [];
assert.deepEqual(await push(), ['phone: passkey created']);
assert.deepEqual(await push(), ['phone: passkey created']);
assert.deepEqual(await push(), ['(Already handled)'], 'this browser never lists them');
loses = false;
answers = hub([change('3')]);
cache.set('/seen', JSON.stringify(change('3')));

// A test from the settings, once.
answers = hub([change('3')]);
there = []; timers = [];
cache.set('/test', '');
assert.deepEqual(await push(), ['Nothing is waiting']);
assert.deepEqual(await push(), ['(Already handled)']);
assert.deepEqual(visible(), ['Already handled']);
await later();
assert.deepEqual(visible(), []);

// Answered on another device: the notification goes, first one and then the other.
wait(['1', 'web']);
assert.deepEqual(await push(), ['web asks for permission']);
wait(['2', 'db'], ['1', 'web']);
assert.deepEqual(await push(), ['2 requests']);
assert.deepEqual(visible(), ['2 requests']);
wait(['2', 'db']);
assert.deepEqual(await push(), ['(db asks for permission)']);
assert.deepEqual(visible(), ['db asks for permission']);
wait();
assert.deepEqual(await push(), ['(Already handled)']);
assert.deepEqual(visible(), ['Already handled']);
// Another push right after: the time of the first one does not remove the second.
assert.deepEqual(await push(), ['(Already handled)']);
assert.equal(timers.length, 1);
assert.deepEqual(visible(), ['Already handled']);
// Another request arrives before that one is removed.
wait(['3', 'web']);
assert.deepEqual(await push(), ['web asks for permission'], 'the same host, but another request');
await later();
assert.ok(visible().includes('web asks for permission'));
// One was answered and another one arrived, in the same push.
wait(['4', 'db']);
assert.deepEqual(await push(), ['db asks for permission']);
// It waits again, because the answer did not reach the host.
wait();
await push();
wait(['4', 'db']);
assert.deepEqual(await push(), ['db asks for permission']);

// Answered on this device: the page says so, and nothing is shown.
there = []; timers = [];
wait(['5', 'web'], ['4', 'db']);
await push();
wait(['5', 'web']);
assert.deepEqual(await tidy(), ['(web asks for permission)']);
assert.deepEqual(visible(), ['web asks for permission']);
assert.deepEqual(await tidy(), []);
wait();
assert.deepEqual(await tidy(), []);
assert.deepEqual(visible(), []);
// The page saw a request before its push: the push still sounds.
wait(['6', 'web']);
assert.deepEqual(await tidy(), []);
assert.deepEqual(await push(), ['web asks for permission']);
// The answer that a tidy waits for is old when a push arrives.
wait();
let go;
slow = new Promise((f) => { go = f; });
const old = tidy();
await new Promise((f) => setImmediate(f));
wait(['7', 'db']);
slow = undefined;
const now = push();
await new Promise((f) => setImmediate(f));
go();
await Promise.all([old, now]);
assert.ok(visible().includes('db asks for permission'), 'an older one removed it');
console.log('sw: all good');
