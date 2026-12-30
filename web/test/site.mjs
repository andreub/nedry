// Tries the project page (site/) in a browser: the simulation, tabs, keyboard, narrow screens, no errors and nothing from outside.
//   ./dev.sh --browser node web/test/site.mjs
import { access, readFile } from 'node:fs/promises';
import { createServer } from 'node:http';
import { extname, join, normalize } from 'node:path';
import puppeteer from 'puppeteer-core';

const root = new URL('../../site/', import.meta.url).pathname;
const types = { '.html': 'text/html', '.css': 'text/css', '.js': 'text/javascript', '.svg': 'image/svg+xml', '.woff2': 'font/woff2' };
// Under /nedry/, as on GitHub Pages.
const server = createServer(async (req, res) => {
  try {
    const path = normalize(new URL(req.url, 'http://x').pathname).replace(/^\/nedry\//, '').replace(/(^|\/)$/, '$1index.html');
    const data = await readFile(join(root, path));
    res.writeHead(200, { 'Content-Type': types[extname(path)] ?? 'text/plain' }).end(data);
  } catch { res.writeHead(404).end(); }
});
await new Promise((done) => server.listen(0, '127.0.0.1', done));
const base = `http://127.0.0.1:${server.address().port}/nedry/`;
const b = await puppeteer.launch({ executablePath: process.env.CHROMIUM ?? '/usr/bin/chromium', headless: true, args: ['--no-sandbox'] });
let bad = 0; const ok = (c, m) => { if (!c) { bad++; console.log('BAD', m); } };
for (const [lang, path] of [['en', ''], ['es', 'es/']]) for (const width of [1280, 390, 360]) {
  const p = await b.newPage(); await p.setViewport({ width, height: 900 });
  p.on('console', (m) => { bad++; console.log('CONSOLE', lang, m.text()); }); p.on('pageerror', (e) => { bad++; console.log('ERROR', e.message); });
  p.on('request', (r) => { if (!r.url().startsWith(base)) { bad++; console.log('OUTSIDE', r.url()); } });
  p.on('response', (r) => { if (r.status() >= 400) { bad++; console.log('MISSING', r.url()); } });
  await p.goto(base + path); await p.evaluate(() => document.fonts.ready);
  const wide = () => p.evaluate(() => document.documentElement.scrollWidth - innerWidth);
  ok(await wide() <= 0, `${lang} ${width} scrolls sideways ${await wide()}`);
  ok(await p.evaluate(() => [...document.querySelectorAll('body *')].every((e) => !e.childNodes.length || parseFloat(getComputedStyle(e).fontSize) >= 14)), 'small text');
  const state = () => p.$eval('#phone', (e) => e.dataset.state), term = () => p.$eval('#term', (e) => e.innerText);
  // Not as root: a tap. As root it is not enough, nor letting go outside.
  const wait = (ms) => new Promise((r) => setTimeout(r, ms)), status = () => p.$eval('#sim-status', (e) => e.textContent);
  const hold = async (ms, away) => {
    await p.$eval('#btn-approve', (e) => e.scrollIntoView({ block: 'center' }));
    const at = await (await p.$('#btn-approve')).boundingBox();
    // At the bottom edge: the button may not get smaller while it is held. And it shows how much is left.
    await p.mouse.move(at.x + 9, at.y + at.height - 3); await p.mouse.down(); await wait(ms / 2);
    ok(await p.$eval('#btn-approve', (e) => { const s = getComputedStyle(e); return /gradient/.test(s.backgroundImage) && !s.backgroundSize.startsWith('0'); }), 'it does not fill'); await wait(ms / 2);
    if (ms > 1000) ok(/let go|suelta/.test(await p.$eval('#btn-approve', (e) => e.textContent)), 'it does not say to let go');
    if (away) await p.mouse.move(at.x + 9, at.y - 60); await p.mouse.up();
  };
  ok(/--as www-data/.test(await term()), 'the first one is root');
  await p.click('#btn-approve'); await wait(1500); ok(await state() === 'approved' && /flushed[^]*0/.test(await term()), 'a tap was not enough');
  await p.click('#sim-tab-2');
  await p.click('#btn-approve'); ok(await state() === 'pending' && /root/.test(await status()), 'a tap approved ' + await status());
  await hold(1150, true); ok(await state() === 'pending', 'let go outside');
  await hold(1150); await wait(1500);
  ok(await state() === 'approved' && /echo \$\?\s+0/.test(await term()), 'approve ' + await term());
  ok(await p.$eval('#btn-deny', (e) => e.disabled), 'deny still on');
  await p.click('#sim-tab-1'); ok(await state() === 'pending' && /jq/.test(await term()), 'tab');
  // With a keyboard, twice.
  await p.focus('#btn-approve'); await p.keyboard.press('Enter'); ok(await state() === 'pending', 'one Enter approved');
  await p.click('#sim-tab-1'); await p.focus('#btn-approve'); await p.keyboard.press('Enter'); ok(await state() === 'pending', 'the first Enter was kept for another request');
  await p.keyboard.press('Enter'); ok(await state() === 'approved', 'twice with the keyboard'); await wait(1500);
  await p.focus('#sim-tab-1'); await p.keyboard.press('ArrowRight'); ok(/rm -rf/.test(await term()), 'arrow');
  await p.click('#btn-deny'); ok(await state() === 'denied' && /nedry: denied/.test(await term()), 'deny');
  await p.click('#btn-replay'); ok(await state() === 'pending', 'replay');
  // The policy: each change, signed and denied.
  const pol = () => p.$eval('#pol', (e) => e.innerText);
  for (const [i, line, gain, after, before] of [[0, '+     run_as: [www-data]', 'www-data', 'any command as www-data, if', 'any command as root, if'],
    [1, '+     run_as: [root, www-data]', 'www-data', 'any command as root or www-data', 'any command as root, if'], [2, '+     who: ci', 'deploy', 'any command as deploy', 'may not ask here']]) {
    await p.click(`#pol-tab-${i}`); const shown = await p.$eval('#pol-term', (e) => e.textContent);
    ok(shown.includes(line) && !shown.includes('whoami') && (await p.$eval('#pol-gains', (e) => e.innerText)).includes(gain), `policy ${i}: ${await pol()}`);
    ok((await p.$eval('#pol-losses', (e) => e.innerText)).includes('root') === (i === 0), 'what it takes away ' + i);
    await p.click('#pol-deny'); ok((await pol()).includes(before) && await p.$eval('#pol-approve', (e) => e.disabled), 'policy denied ' + i);
    await p.click('#pol-replay'); await p.click('#pol-approve'); ok((await pol()).includes(after) && await p.$eval('#pol-phone', (e) => e.dataset.state) === 'approved', 'policy signed ' + i);
    ok(await wide() <= 0, 'the policy scrolls the page');
  }
  if (process.env.NEDRY_SHOTS && lang === 'es') { for (const i of [0, 1]) { await p.click('#sim-tab-' + i); await (await p.$('#sim')).screenshot({ path: `${process.env.NEDRY_SHOTS}/sim${i}-${width}.png` }); } await p.click('#pol-tab-0'); await (await p.$('#policy')).screenshot({ path: `${process.env.NEDRY_SHOTS}/policy-${width}.png` }); }
  for (const w of ['hub', 'phone']) { await p.click('#t-' + w); ok(await p.$eval('.is-taken', (e) => e.dataset.node) === w && await p.$eval('#p-' + w, (e) => !e.hidden) && await p.$eval('#p-agent', (e) => e.hidden), 'attack ' + w); }
  await p.click('#tab-install'); ok(await p.$eval('#panel-install', (e) => !e.hidden), 'install'); ok(await wide() <= 0, 'install scrolls');
  ok(await p.evaluate(() => { const r = (q) => document.querySelector('#panel-install ' + q).getBoundingClientRect(); const [c, k, x] = [r('[data-copy]'), r('#code-install'), r('.codebox')]; return c.top < k.top + 20 && x.right - c.right < 20; }), 'the copy button is not at the top right');
  // On a wide screen each command is whole, and what is copied has no prompts.
  if (width === 1280) ok(await p.$eval('#panel-install pre', (e) => e.scrollWidth <= e.clientWidth), 'a command does not fit');
  const copied = await p.$eval('#code-install', (e) => e.textContent);
  ok(!/^\$ /m.test(copied) && copied.trim().split('\n').length === 7 && copied.includes('my-host \\\n'), 'what is copied: ' + copied);
  await p.click('#panel-install [data-copy]'); await new Promise((r) => setTimeout(r, 200)); ok(/copied|copiado/.test(await p.$eval('#panel-install [data-copy]', (e) => e.textContent)), 'copy');
  ok(await p.evaluate(() => new Set([...document.querySelectorAll('[id]')].map((e) => e.id)).size === document.querySelectorAll('[id]').length), 'repeated id');
  await p.close();
}
const p = await b.newPage(); await p.setJavaScriptEnabled(false); await p.goto(`${base}es/`);
ok(await p.$eval('#p-hub', (e) => e.checkVisibility()) && await p.$eval('.nojs', (e) => e.checkVisibility()), 'unreadable without JavaScript');
await b.close(); server.close();

// llms.txt, for assistants: each file and each section of the README that it names exists.
const llms = await readFile(join(root, 'llms.txt'), 'utf8'), repo = new URL('../../', import.meta.url).pathname;
ok(/^# Nedry\n\n> \S/.test(llms), 'llms.txt has to start with the name and a summary');
const files = [...llms.matchAll(/raw\.githubusercontent\.com\/andreub\/nedry\/main\/([^)\s]+)/g)].map((m) => m[1]);
// Every command names the images of this version, and nobody is told to download another one.
const cargo = (await readFile(join(repo, 'Cargo.toml'), 'utf8')).match(/^version = "(.*)"/m)[1];
for (const f of ['README.md', 'examples/hub/compose.yaml', 'site/index.html', 'site/es/index.html', 'site/llms.txt']) {
  const named = [...(await readFile(join(repo, f), 'utf8')).matchAll(/nedry-(?:hub|host):(\d[\w.]*\w)|-b v(\d[\w.]*\w)/g)].map((m) => m[1] ?? m[2]);
  ok(named.length && named.every((v) => v === cargo), `${f} names ${named}, and this is ${cargo}`);
}
ok(files.length > 5, 'llms.txt links nothing');
for (const [page, href] of [['index.html', 'llms.txt'], ['es/index.html', '../llms.txt']]) {
  const foot = (await readFile(join(root, page), 'utf8')).match(/<footer[\s\S]*<\/footer>/)[0];
  ok(foot.includes(`href="${href}"`), page + ' does not link llms.txt in its footer');
}
for (const f of files) await access(join(repo, f)).catch(() => ok(false, 'llms.txt names a file that is not there: ' + f));
const readme = await readFile(join(repo, 'README.md'), 'utf8');
for (const [, title] of llms.match(/- \[README\].*/)[0].matchAll(/"([^"]+)"/g)) ok(readme.includes(`\n## ${title}\n`), 'llms.txt names a section that is not in the README: ' + title);
console.log(bad ? `${bad} problems` : 'site: all good');
process.exitCode = bad ? 1 : 0;
