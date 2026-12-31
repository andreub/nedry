// What this page keeps between visits: the key of the GitHub App, and what it learned of each host. It is encrypted, and only a
// passkey of this page opens it. The hub keeps the copy, and cannot read it nor change it.
import { b64, join, unb64 } from '../src/sign.js';

const text = new TextEncoder(), random = (n) => crypto.getRandomValues(new Uint8Array(n));
const INSIDE = 'nedry/v1/vault';

async function box(key, bytes, about) {
  const iv = random(12);
  return b64(join(iv, new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: text.encode(about) }, key, bytes))));
}
async function unbox(key, boxed, about) {
  const all = unb64(boxed);
  return new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: all.slice(0, 12), additionalData: text.encode(about) }, key, all.slice(12)));
}
const aes = (raw) => crypto.subtle.importKey('raw', raw, 'AES-GCM', false, ['encrypt', 'decrypt']);

/** The key that comes from the secret of a passkey. Another use of that secret than the signature. */
export async function vaultKey(prf) {
  const key = await crypto.subtle.importKey('raw', prf, 'HKDF', false, ['deriveKey']);
  return crypto.subtle.deriveKey({ name: 'HKDF', hash: 'SHA-256', salt: new Uint8Array(0), info: text.encode('nedry/v1/vault-key') }, key, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
}

/** Each passkey has its own copy of the key of the vault, so a second one opens it too. */
export class Vault {
  #key; #raw;
  constructor(keys, raw, key, inside) { this.keys = keys; this.#raw = raw; this.#key = key; this.inside = inside; }

  static async create(id, key) {
    const raw = random(32), vault = new Vault({}, raw, await aes(raw), { v: 1, app: null, hosts: {} });
    await vault.admit(id, key);
    return vault;
  }
  /** Fails if that passkey is not one of its own, or if anybody changed a single bit. */
  static async open(sealed, id, key) {
    const { v, keys, box } = JSON.parse(new TextDecoder().decode(unb64(sealed)));
    if (v !== 1 || !Object.hasOwn(keys, id)) throw new Error('not of this passkey');
    const raw = await unbox(key, keys[id], id), opened = await aes(raw);
    return new Vault(keys, raw, opened, JSON.parse(new TextDecoder().decode(await unbox(opened, box, INSIDE))));
  }
  static ids(sealed) {
    try { return Object.keys(JSON.parse(new TextDecoder().decode(unb64(sealed))).keys); } catch { return []; }
  }
  async admit(id, key) { this.keys = { ...this.keys, [id]: await box(key, this.#raw, id) }; }
  async seal() {
    const inside = await box(this.#key, text.encode(JSON.stringify(this.inside)), INSIDE);
    return b64(text.encode(JSON.stringify({ v: 1, keys: this.keys, box: inside })));
  }
  /** Forgets what it can. */
  close() { this.#raw.fill(0); this.#raw = this.#key = null; this.inside = null; }
}
