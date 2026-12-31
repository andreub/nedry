// The workflow of a repository. The page writes its own copy of the gate and takes from the host only the rules, so a host that
// was broken into cannot put another program in a main branch.
import GATE from '../../crates/nedry/gate/gate.sh';
import WORKFLOW from '../../crates/nedry/gate/gate.yml';
import { b64, hex, join, sha256, unb64 } from '../src/sign.js';

const text = new TextEncoder(), SECONDS = 900;
const SPKI = new Uint8Array([48, 89, 48, 19, 6, 7, 42, 134, 72, 206, 61, 2, 1, 6, 8, 42, 134, 72, 206, 61, 3, 1, 7, 3, 66, 0]);
const usual = (bytes) => { const s = b64(bytes).replace(/-/g, '+').replace(/_/g, '/'); return s + '='.repeat((4 - (s.length % 4)) % 4); };
const hash = async (s) => hex(await sha256(text.encode(s)));

/** The settings inside of a workflow of Nedry, or null if it is another thing. */
export function settingsOf(workflow) {
  const line = /^      SETTINGS: '(.*)'$/m.exec(workflow);
  try { return line && JSON.parse(line[1].replaceAll("''", "'")); } catch { return null; }
}

// A whole name, or a start and `*`. Never everything, because one of them would be the main branch.
/** More would not be read back. */
export const MOST = 50;
const NAME = /^[\w.@+-]+(\/[\w.@+-]+)*(\/?\*)?$/;
const fine = (list) => Array.isArray(list) && list.length < 100 && list.every((n) => typeof n === 'string' && n.length < 200 && NAME.test(n));

/** Only what the person can see and only for the passkeys that this page knows. Throws if there is anything else. */
export function rulesOf(settings, points) {
  const known = points.map((p) => usual(join(SPKI, unb64(p)))), rules = settings?.rules;
  if (!Array.isArray(rules) || !rules.length || rules.length > MOST) throw new Error('rules');
  return rules.map(({ branches, tags, keys, ...more }) => {
    if (Object.keys(more).length || !fine(branches) || !fine(tags) || !Array.isArray(keys) || !keys.length || !keys.every((k) => known.includes(k))) throw new Error('rules');
    return { branches, keys, tags };
  });
}

/** `there` are the rules that the repository has already, of this host or of another one with the same hub. */
export async function workflow(rules, there, hub) {
  const all = [...there, ...rules].map((r) => JSON.stringify(r));
  const settings = { origin_sha256: await hash(hub), rp_sha256: await hash(new URL(hub).hostname), rules: [...new Set(all)].map((r) => JSON.parse(r)), seconds: SECONDS };
  // Inside of quotes of YAML, and never the start of an expression of GitHub.
  const said = JSON.stringify(settings).replaceAll("'", "''").replaceAll('$', '\\u0024');
  const gate = GATE.replace(/\n$/, '').split('\n').map((l) => (l ? `          ${l}` : '')).join('\n');
  return WORKFLOW.replace('@@GATE@@', () => gate).replace('@@SETTINGS@@', () => said);
}
