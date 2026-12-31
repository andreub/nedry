// Puts the page that gives access in one file, that loads nothing else and only talks to GitHub: build.mjs STYLE SCRIPT OUT
import { createHash } from 'node:crypto';
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname } from 'node:path';

const [style, script, out] = process.argv.slice(2), read = (f) => readFileSync(f, 'utf8');
const hash = (s) => `'sha256-${createHash('sha256').update(s).digest('base64')}'`;
const css = read(style), js = read(script);
if (/<\/script|<!--/i.test(js)) throw new Error('the script would end before its end');
const policy = `default-src 'none'; script-src ${hash(js)}; style-src ${hash(css)}; img-src data:; connect-src https://api.github.com; form-action https://github.com 'self'; base-uri 'none'`;
mkdirSync(dirname(out), { recursive: true });
writeFileSync(out, read(new URL('page.html', import.meta.url)).replace('{{POLICY}}', () => policy).replace('{{STYLE}}', () => css).replace('{{SCRIPT}}', () => js));
