// The two signatures, from one use of the passkey.
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';
import { during } from './ui.js';

const text = new TextEncoder();
export const b64 = (bytes) => { let s = ''; for (const b of new Uint8Array(bytes)) s += String.fromCharCode(b); return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, ''); };
export const unb64 = (s) => Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/')), (c) => c.charCodeAt(0));
export const hex = (bytes) => [...bytes].map((b) => b.toString(16).padStart(2, '0')).join('');
export const join = (...parts) => { const all = new Uint8Array(parts.reduce((n, p) => n + p.length, 0)); let at = 0; for (const p of parts) { all.set(p, at); at += p.length; } return all; };
export const sha256 = async (bytes) => new Uint8Array(await crypto.subtle.digest('SHA-256', bytes));

export async function hmac(key, bytes) {
  const k = await crypto.subtle.importKey('raw', key, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  return crypto.subtle.sign('HMAC', k, bytes);
}

export class NoPrf extends Error {}

/** Same as `nedry_core::challenge`. */
export const challenge = (context, bytes) => sha256(join(text.encode(context), new Uint8Array(1), bytes));

async function mldsaKey(prf) {
  const key = await crypto.subtle.importKey('raw', prf, 'HKDF', false, ['deriveBits']);
  const seed = new Uint8Array(await crypto.subtle.deriveBits({ name: 'HKDF', hash: 'SHA-256', salt: new Uint8Array(0), info: text.encode('nedry/v1/ml-dsa-65') }, key, 256));
  const pair = ml_dsa65.keygen(seed);
  seed.fill(0);
  return pair;
}

/** Signs `bytes` with both keys. The ML-DSA key is derived for this use and forgotten. */
export const sign = (...all) => during(() => signed(...all));
async function signed(context, bytes, credentialIds) {
  const credential = await navigator.credentials.get({ publicKey: {
    challenge: await challenge(context, bytes), rpId: location.hostname, userVerification: 'required', timeout: 120000,
    allowCredentials: credentialIds.map((id) => ({ type: 'public-key', id: unb64(id) })),
    extensions: { prf: { eval: { first: text.encode('nedry/v1/prf') } } },
  } });
  const first = credential.getClientExtensionResults().prf?.results?.first;
  if (!first) throw new NoPrf();
  const prf = new Uint8Array(first.buffer ?? first).slice();
  const pair = await mldsaKey(prf);
  const mldsa65 = b64(ml_dsa65.sign(bytes, pair.secretKey, { context: text.encode(context) }));
  prf.fill(0); pair.secretKey.fill(0);
  const r = credential.response;
  return {
    assertion: { credential_id: b64(credential.rawId), client_data: b64(r.clientDataJSON), authenticator_data: b64(r.authenticatorData), es256: b64(r.signature), mldsa65 },
    mldsa65Public: pair.publicKey,
  };
}

/** Creates the passkey, unless this device has one of `known`. Returns its id and the P-256 point (65 bytes). */
export const createPasskey = (...all) => during(() => created(...all));
async function created(user, known) {
  const credential = await navigator.credentials.create({ publicKey: {
    rp: { id: location.hostname, name: 'Nedry' }, user: { id: crypto.getRandomValues(new Uint8Array(16)), name: user, displayName: user },
    challenge: crypto.getRandomValues(new Uint8Array(32)), pubKeyCredParams: [{ type: 'public-key', alg: -7 }], timeout: 120000,
    excludeCredentials: known.map((id) => ({ type: 'public-key', id: unb64(id) })),
    authenticatorSelection: { residentKey: 'required', userVerification: 'required' }, extensions: { prf: {} },
  } });
  return { id: b64(credential.rawId), es256: point(credential) };
}

/** Safari does not return `getPublicKey()` for iCloud passkeys, so there it comes from the attestation object. */
function point(credential) {
  let spki = null;
  try { spki = credential.response.getPublicKey(); } catch { /* same as not having it */ }
  if (spki?.byteLength === 91) return new Uint8Array(spki).slice(26);
  const all = new Uint8Array(credential.response.attestationObject), id = new Uint8Array(credential.rawId);
  const at = all.findIndex((_, i) => id.every((b, n) => all[i + n] === b));
  const cose = all.slice(at + id.length, at + id.length + 77);
  // {1: 2, 3: -7, -1: 1, -2: x, -3: y}, the only encoding that WebAuthn allows for this key.
  if (at < 0 || hex(cose.slice(0, 10)) !== 'a5010203262001215820' || hex(cose.slice(42, 45)) !== '225820') throw new Error('unexpected public key');
  return join(new Uint8Array([4]), cose.slice(10, 42), cose.slice(45));
}
