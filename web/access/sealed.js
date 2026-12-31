// A request for access, as the host signed it. The hub carried it, so nothing of it counts before this.
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';
import { b64, challenge, join, sha256, unb64 } from '../src/sign.js';

const text = new TextEncoder();
/** Same as `nedry_core::host_key_id`. */
export const hostKeyId = async (es256, mldsa65) => b64(await sha256(join(text.encode('nedry/v1/host-key'), new Uint8Array(1), text.encode(`${es256}\n${mldsa65}`))));

/** From the form of ASN.1 to the two numbers of 32 bytes that the browser wants. */
function plain(der) {
  const out = new Uint8Array(64); let at = 2;
  for (const end of [32, 64]) {
    const size = der[at + 1], number = der.slice(at + 2, at + 2 + size); at += 2 + size;
    const short = number[0] === 0 ? number.slice(1) : number;
    if (short.length > 32 || !size) throw new Error('signature');
    out.set(short, end - short.length);
  }
  if (der[0] !== 0x30 || at !== der.length) throw new Error('signature');
  return out;
}

/** The bytes and what they say, only if `host` signed them. */
export async function verified(sealed, host) {
  if (!host || await hostKeyId(sealed.host_es256, sealed.host_mldsa65) !== host.host_key) return null;
  const bytes = unb64(sealed.access), said = await challenge('nedry/v1/access', bytes);
  try {
    const key = await crypto.subtle.importKey('raw', unb64(sealed.host_es256), { name: 'ECDSA', namedCurve: 'P-256' }, false, ['verify']);
    const one = await crypto.subtle.verify({ name: 'ECDSA', hash: 'SHA-256' }, key, plain(unb64(sealed.es256)), said);
    const two = ml_dsa65.verify(unb64(sealed.mldsa65), bytes, unb64(sealed.host_mldsa65), { context: text.encode('nedry/v1/access-host') });
    return one && two;
  } catch { return false; }
}
