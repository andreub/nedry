// The messages are for any phone: whoever names Apple names Google too. Only the help for the iPhone, which only an iPhone shows, may not.
import { readFileSync } from 'node:fs';
const onlyOnIphone = ['install', 'openSafari'];
const source = readFileSync(new URL('../src/texts.js', import.meta.url), 'utf8');
const wrong = [...source.matchAll(/(\w+): '((?:[^'\\]|\\.)*)'/g)]
  .filter(([, key, text]) => /apple|icloud|iphone|safari|face id|touch id/i.test(text) && !/google/i.test(text) && !onlyOnIphone.includes(key));
if (wrong.length) { console.error(wrong.map(([, key, text]) => `${key}: ${text}`).join('\n')); process.exit(1); }
