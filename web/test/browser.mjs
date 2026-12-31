// A real browser with a virtual passkey, driven by the Rust tests: one JSON command per line, one answer per line.
import { createInterface } from 'node:readline';
import { generateKeyPairSync } from 'node:crypto';
import { readFileSync } from 'node:fs';
import puppeteer from 'puppeteer-core';
import { github, now, start } from './github.mjs';

const [port, language, prf] = process.argv.slice(2);
const browser = await puppeteer.launch({
  executablePath: '/usr/bin/chromium', acceptInsecureCerts: true,
  args: ['--no-sandbox', `--lang=${language}`, `--host-resolver-rules=MAP nedry.example.com:443 127.0.0.1:${port}`],
  env: { ...process.env, LANGUAGE: language },
});
const page = await browser.newPage();
const problems = [];
page.on('pageerror', (e) => problems.push(String(e.message)));
page.on('console', (m) => m.type() === 'error' && problems.push(m.text()));
page.on('dialog', (d) => { problems.push('dialog'); d.dismiss(); });
await page.setViewport({ width: 393, height: 852, deviceScaleFactor: 2, isMobile: true, hasTouch: true });
await page.setExtraHTTPHeaders({ 'Accept-Language': language });
await page.evaluateOnNewDocument((l) => Object.defineProperty(navigator, 'language', { get: () => l }), language);
// Safari does not return the public key here, so neither does this browser.
await page.evaluateOnNewDocument(() => { AuthenticatorAttestationResponse.prototype.getPublicKey = () => null; });
const cdp = await page.createCDPSession();
await cdp.send('WebAuthn.enable');
await cdp.send('WebAuthn.addVirtualAuthenticator', { options: { protocol: 'ctap2', ctap2Version: 'ctap2_1', transport: 'internal', hasResidentKey: true, hasUserVerification: true, isUserVerified: true, automaticPresenceSimulation: true, hasPrf: prf === 'prf' } });

let given;
const operations = {
  // The page that gives access, on its own address, and a pretend GitHub. `more` is how that one is.
  outside: async (more) => {
    const pair = generateKeyPairSync('rsa', { modulusLength: 2048 }), said = github(pair.publicKey);
    const file = readFileSync(new URL('../dist/access/index.html', import.meta.url), 'utf8');
    start({ app: { id: 9, slug: 'nedry-x', pem: pair.privateKey.export({ type: 'pkcs1', format: 'pem' }), owner: { login: 'example' } }, ...more.github });
    const cors = { 'access-control-allow-origin': '*', 'access-control-allow-headers': 'authorization, content-type, x-github-api-version', 'access-control-allow-methods': 'GET, POST, PUT, DELETE' };
    await page.setRequestInterception(true);
    page.on('framenavigated', (f) => { given = /#give\.(.*)$/.exec(f.url())?.[1] ?? given; });
    page.on('request', async (r) => {
      const url = new URL(r.url());
      if (url.host === 'nedry.example.com' || url.protocol === 'data:') return r.continue();
      if (url.origin === 'https://access.example.com' && url.pathname === '/nedry/') return r.respond({ status: 200, contentType: 'text/html', body: file });
      if (url.origin === 'https://github.com' && url.pathname === '/settings/apps/new' && r.method() === 'POST') {
        const asked = JSON.parse(new URLSearchParams(r.postData() ?? await r.fetchPostData()).get('manifest'));
        return r.respond({ status: 302, headers: { location: `${asked.redirect_url}?code=the-code&state=${url.searchParams.get('state')}` } });
      }
      if (url.origin === 'https://api.github.com') {
        if (r.method() === 'OPTIONS') return r.respond({ status: 204, headers: cors });
        const headers = r.headers(), answer = await said(r.url(), { method: r.method(), headers: { Authorization: headers.authorization }, body: r.postData() }).catch((e) => { problems.push(String(e)); return new Response('{}', { status: 500 }); });
        return r.respond({ status: answer.status, headers: { ...cors, 'content-type': 'application/json' }, body: await answer.text() });
      }
      problems.push(`not expected: ${r.url()}`);
      return r.abort();
    });
  },
  link: async ({ url }) => { await page.goto(url); },
  github: async () => now(),
  // The list again, and from there the same request as a hub that lies would bring it.
  changed: async ({ from, to }) => {
    const seen = new Promise((r) => page.once('framenavigated', r));
    await page.evaluate((f, t, given) => {
      const enc = (s) => btoa(String.fromCharCode(...new TextEncoder().encode(s))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
      const dec = (s) => new TextDecoder().decode(Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/')), (c) => c.charCodeAt(0)));
      const all = JSON.parse(dec(given)); all.sealed.access = enc(dec(all.sealed.access).replaceAll(f, t));
      location.hash = `give.${enc(JSON.stringify(all))}`;
    }, from, to, given);
    await seen;
    await page.waitForFunction((t) => document.querySelector('main').innerText.includes(t), { timeout: 5000 }, to);
  },
  // The clock of the page, some seconds ahead.
  later: async ({ by }) => { await page.evaluate((s) => { const now = Date.now; Date.now = () => now() + s * 1000; }, by); },
  where: async ({ starts }) => { await page.waitForFunction((s) => location.href.startsWith(s), { timeout: 8000 }, starts); return page.url(); },
  goto: async ({ url }) => { const r = await page.goto(url); await page.waitForSelector('h1'); return { status: r.status(), bytes: (await r.buffer()).length }; },
  click: async ({ at }) => { await page.waitForSelector(`${at}:not([disabled])`, { timeout: 5000 }); 
    // The button for something dangerous is held, like a person does. `tap` presses it for a moment.
    await page.click(at, { delay: (await page.$eval(at, (e) => e.classList.contains('hold'))) ? 1150 : 0 }); },
  tap: async ({ at }) => { await page.waitForSelector(`${at}:not([disabled])`, { timeout: 5000 }); await page.click(at); },
  // With a finger: `away` lifts it outside of the button.
  finger: async ({ at, ms, away, large }) => {
    if (large) await page.evaluate(() => { document.documentElement.style.fontSize = '24px'; });
    await page.$eval(at, (e) => e.scrollIntoView({ block: 'center' }));
    const box = await (await page.waitForSelector(`${at}:not([disabled])`, { timeout: 5000 })).boundingBox(), x = box.x + box.width / 2, y = box.y + box.height - 4;
    // With large letters the hint needs more lines, and it goes away while the button is held.
    if (await page.evaluate(() => innerWidth) > 393) throw new Error('the page is wider than the screen');
    await page.touchscreen.touchStart(x, y);
    await new Promise((r) => setTimeout(r, ms));
    const now = await page.$eval(at, (e) => e.getBoundingClientRect().height); if (now < box.height - 1) throw new Error(`the button went from ${box.height} to ${now}`);
    if (away) await page.touchscreen.touchMove(x, y - 200);
    await page.touchscreen.touchEnd();
  },
  // With a mouse: lifted above the button, and then pressed there and lifted on the button.
  drag: async ({ at }) => {
    const box = await (await page.waitForSelector(`${at}:not([disabled])`, { timeout: 5000 })).boundingBox(), x = box.x + box.width / 2, y = box.y + box.height / 2;
    for (const [from, to] of [[y, y - 200], [y - 200, y]]) {
      await page.mouse.move(x, from); await page.mouse.down();
      await new Promise((r) => setTimeout(r, 600));
      await page.mouse.move(x, to); await page.mouse.up();
    }
  },
  // Enter kept down: the keyboard repeats it.
  held: async ({ at }) => { await page.focus(at); for (let i = 0; i < 8; i++) { await page.keyboard.down('Enter'); await new Promise((r) => setTimeout(r, 100)); } await page.keyboard.up('Enter'); },
  key: async ({ at, key }) => { await page.focus(at); await page.keyboard.press(key); },
  wait: async ({ ms }) => { await new Promise((r) => setTimeout(r, ms)); },
  phaseNow: async () => page.evaluate(() => document.body.dataset.phase),
  fill: async ({ at, text }) => { await page.waitForSelector(at, { timeout: 5000 }); await page.$eval(at, (e, t) => { e.value = t; e.dispatchEvent(new Event('input')); }, text); },
  value: async ({ at }) => { await page.waitForSelector(at, { timeout: 5000 }); return page.$eval(at, (e) => e.value); },
  attribute: async ({ at, name }) => { await page.waitForSelector(at, { timeout: 5000 }); return page.$eval(at, (e, n) => e.getAttribute(n), name); },
  text: async ({ at }) => { await page.waitForSelector(at, { timeout: 5000 }); if (await page.evaluate(() => document.documentElement.scrollWidth > innerWidth)) throw new Error('the page is wider than the screen'); return page.$eval(at, (e) => e.innerText); },
  phase: async ({ is }) => { await page.waitForFunction((p) => document.body.dataset.phase === p, { timeout: 5000 }, is); },
  status: async ({ has }) => { await page.waitForFunction((t) => document.querySelector('.status').innerText.includes(t), { timeout: 5000 }, has); },
  slowStatus: async ({ has }) => { await page.waitForFunction((t) => document.querySelector('.status').innerText.includes(t), { timeout: 12000 }, has); },
  // The next time, the person closes the question of the phone. (The virtual passkey stays locked after a failed check.)
  refuseOnce: async ({ after = 0 }) => page.evaluate((after) => {
    const real = navigator.credentials.get.bind(navigator.credentials);
    navigator.credentials.get = async (options) => {
      if (after-- > 0) return real(options);
      navigator.credentials.get = real;
      throw new DOMException('no', 'NotAllowedError');
    };
  }, after),
  has: async ({ at, text }) => { await page.waitForFunction((a, t) => document.querySelector(a)?.innerText.includes(t), { timeout: 5000 }, at, text); },
  focus: async ({ at }) => { await page.focus(at); },
  focused: async () => page.evaluate(() => `${document.activeElement.dataset.filter ?? document.activeElement.getAttribute('href')} ${Math.round(scrollY)}`),
  gone: async ({ at }) => { await page.waitForFunction((a) => !document.querySelector(a), { timeout: 5000 }, at); },
  colour: async ({ at }) => { await page.waitForSelector(at, { timeout: 5000 }); return page.$eval(at, (e) => getComputedStyle(e).backgroundColor); },
  elements: async ({ at }) => (await page.$$(at)).length,
  // A phone that only offers security keys and other devices: the person closes the question.
  android: async () => page.setUserAgent('Mozilla/5.0 (Linux; Android 15) AppleWebKit/537.36 Chrome/143.0.0.0 Mobile Safari/537.36'),
  refuseCreateOnce: async () => page.evaluate(() => {
    const real = navigator.credentials.create.bind(navigator.credentials);
    navigator.credentials.create = async () => { navigator.credentials.create = real; throw new DOMException('no', 'NotAllowedError'); };
  }),
  hidden: async ({ at }) => page.$eval(at, (e) => e.hidden),
  noPasskeys: async () => page.evaluateOnNewDocument(() => { delete window.PublicKeyCredential; }),
  // No real push service here: only what the page does with the answer of the browser.
  pretendPush: async ({ endpoint }) => page.evaluateOnNewDocument((e) => {
    Notification.requestPermission = async () => 'granted';
    // Every page of the site sees the same one, like in a real browser.
    const on = { endpoint: e, unsubscribe: async () => { localStorage.removeItem('pretend-push'); } };
    PushManager.prototype.subscribe = async () => { localStorage.setItem('pretend-push', 'on'); return on; };
    PushManager.prototype.getSubscription = async () => (localStorage.getItem('pretend-push') ? on : null);
  }, endpoint),
  // Opens the list as if it were of an older hub, and says how many times it was loaded until it is the one of this hub.
  oldPage: async () => {
    const cdp = await page.createCDPSession();
    let loads = 0;
    page.on('load', () => { loads++; });
    cdp.on('Fetch.requestPaused', async ({ requestId, responseHeaders, responseStatusCode }) => {
      const { body, base64Encoded } = await cdp.send('Fetch.getResponseBody', { requestId });
      const text = Buffer.from(body, base64Encoded ? 'base64' : 'utf8').toString();
      const old = loads ? text : text.replace(/"page":"[^"]+"/, '"page":"old"');
      await cdp.send('Fetch.fulfillRequest', { requestId, responseCode: responseStatusCode, responseHeaders, body: Buffer.from(old).toString('base64') });
    });
    await cdp.send('Fetch.enable', { patterns: [{ requestStage: 'Response', resourceType: 'Document' }] });
    await page.goto(new URL('/', page.url()).href);
    await new Promise((r) => setTimeout(r, 2500));
    await cdp.detach();
    return loads;
  },
  // Counts what the page asks the worker to tidy. The 31 seconds of the page are one here.
  countTidy: async () => page.evaluateOnNewDocument(() => {
    window.tidied = 0;
    ServiceWorker.prototype.postMessage = () => { window.tidied++; };
    const wait = window.setTimeout;
    window.setTimeout = (f, ms, ...more) => wait(f, ms === 31000 ? 1000 : ms, ...more);
  }),
  // How many until now, and how many after the page comes back to the front.
  tidied: async () => {
    await new Promise((r) => setTimeout(r, 1500));
    return page.evaluate(async () => {
      const before = window.tidied;
      document.dispatchEvent(new Event('visibilitychange'));
      await new Promise((r) => setTimeout(r, 200));
      return [before, window.tidied];
    });
  },
  // What the page of another browser tells the hub about its notifications.
  says: async ({ agent, touch, endpoint }) => {
    const other = await browser.newPage();
    await other.setUserAgent(agent);
    await other.evaluateOnNewDocument((points, e) => {
      Object.defineProperty(navigator, 'maxTouchPoints', { get: () => points });
      PushManager.prototype.getSubscription = async () => ({ endpoint: e });
    }, touch, endpoint);
    const asked = other.waitForRequest((r) => r.url().endsWith('/api/v1/push/on'), { timeout: 8000 });
    await other.goto(new URL('/', page.url()).href);
    const { closes } = JSON.parse((await asked).postData());
    await other.close();
    return closes;
  },
  height: async ({ is }) => page.setViewport({ ...page.viewport(), height: is }),
  // Presses the button for what is below. How far it went, and how much of the page was in view.
  further: async () => {
    const look = () => page.evaluate(() => {
      const at = (s) => document.querySelector(s).getBoundingClientRect();
      return { y: scrollY, view: at('.dock').top - at('.bar').bottom, red: Boolean(document.querySelector('.below.red')) };
    });
    const before = await look();
    await page.evaluate(() => document.querySelector('.below').click());
    await new Promise((r) => setTimeout(r, 100));
    return { ...before, moved: (await look()).y - before.y };
  },
  // Delivers a push to the worker, like the browser does, and says which notifications it shows. With `keep`, the ones from
  // before stay, and it waits until something changes.
  /** Where each notification leads. */
  leads: async () => page.evaluate(async () => (await (await navigator.serviceWorker.ready).getNotifications()).map((n) => `${n.tag}: ${n.data?.to ?? 'nowhere'}`).sort()),
  ring: async ({ keep }) => {
    await browser.defaultBrowserContext().overridePermissions(new URL(page.url()).origin, ['notifications']);
    const worker = await page.createCDPSession();
    const found = new Promise((done) => worker.on('ServiceWorker.workerRegistrationUpdated', ({ registrations: [r] }) => r && done(r.registrationId)));
    await worker.send('ServiceWorker.enable');
    const all = () => page.evaluate(async () => {
      const list = await (await navigator.serviceWorker.ready).getNotifications();
      return list.map((n) => `${n.tag}: ${n.title} | ${n.body.replace(/\d+:\d+\s[AP]M/, "TIME")}`).sort();
    });
    if (!keep) await page.evaluate(async () => { for (const n of await (await navigator.serviceWorker.ready).getNotifications()) n.close(); });
    // A busy browser loses one now and then, so it is delivered again if nothing at all appears. A notification that the worker
    // lost would still be noticed: the second time it would say something else.
    const registrationId = await found;
    const before = String(await all());
    let shown = [];
    for (let i = 0; i < 80 && (!shown.length || String(shown) === before); i++) {
      if (i % 40 === 0) await worker.send('ServiceWorker.deliverPushMessage', { origin: new URL(page.url()).origin, registrationId, data: '' });
      await new Promise((r) => setTimeout(r, 100));
      shown = await all();
    }
    await new Promise((r) => setTimeout(r, 300));
    await worker.detach();
    return all();
  },
  notifications: async ({ are }) => {
    await page.waitForFunction(async (n) => (await (await navigator.serviceWorker.ready).getNotifications()).length === n, { timeout: 6000, polling: 100 }, are);
  },
  forgetNews: async () => page.evaluate(() => caches.delete('news')),
  waiting: async ({ is }) => { await page.waitForFunction((n) => document.body.dataset.waiting === n, { timeout: 5000 }, String(is)); },
  dark: async () => page.emulateMediaFeatures([{ name: 'prefers-color-scheme', value: 'dark' }]),
  shot: async ({ path }) => {
    // The page may be changing at that moment.
    for (let left = 3; ; left--) try { await page.waitForSelector('h1'); await page.screenshot({ path, fullPage: true }); return; } catch (e) { if (!left) throw e; await new Promise((r) => setTimeout(r, 200)); }
  },
  problems: async () => problems,
};
console.log('ready');
for await (const line of createInterface({ input: process.stdin })) {
  const command = JSON.parse(line);
  try { console.log(JSON.stringify({ ok: (await operations[command.op](command)) ?? null })); } catch (e) { console.log(JSON.stringify({ error: `${line}: ${e.message}; ${problems.join('; ')}` })); }
}
await browser.close();
