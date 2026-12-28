// Creating the passkey, once for every host, and adding hosts with it.
import { T, spanish } from './texts.js';
import { NoPrf, b64, createPasskey, hmac, sha256, join, sign, unb64 } from './sign.js';
import { bar, card, el, post, safe, section, small, title } from './ui.js';

const text = new TextEncoder();
const explain = (e) => (e instanceof NoPrf ? T.noPrf : e.name === 'NotAllowedError' || e.name === 'AbortError' ? T.cancelled : e.name === 'InvalidStateError' ? T.haveOne : e.message === '409' ? T.tooMany : T.failedSend);

/** The main button of a page. Each use of the passkey has its own tap: Safari may refuse a second one without it. */
function action(label) {
  const button = el('button', { class: 'go', type: 'button' }, label), status = el('p', { class: 'status', role: 'status' });
  const say = (message, kind = '') => { status.textContent = message; status.className = `status ${kind}`; };
  const does = (work) => { button.onclick = async () => {
    button.disabled = true; say(T.signing);
    try { await work(); } catch (e) { button.disabled = false; say(explain(e), 'bad'); }
  }; };
  return { button, status, say, does };
}
const checked = async (answer) => { if (!answer.ok) throw new Error(String(answer.status)); };

export function passkeyPage(app, { passkeys }) {
  document.title = `Nedry: ${T.create}`;
  // Whoever comes from the link of a host goes back to it.
  const next = location.hash.length > 1 ? `/pair${location.hash}` : '/';
  const { button, status, say, does } = action(T.create);
  const steps = section([], card('', el('p', {}, T.createWhy), small(T.createSteps)), card('claim', el('p', {}, T.createHint)));
  const heading = title(T.createTitle), actions = el('div', { class: 'actions' }, button);
  app.replaceChildren(bar(heading), steps, actions, status);
  does(async () => {
    const passkey = await createPasskey('Nedry', passkeys.map((p) => p.id));
    button.textContent = T.check; button.disabled = false; say('');
    does(async () => {
      const { assertion, mldsa65Public } = await sign('nedry/v1/enroll', text.encode(location.hostname), [passkey.id]);
      await checked(await post('/api/v1/passkeys', { es256: b64(passkey.es256), mldsa65: b64(mldsa65Public), assertion }));
      document.body.dataset.phase = 'created';
      heading.textContent = T.created;
      steps.replaceChildren(el('p', {}, next === '/' ? T.createdNext : T.createdBack));
      actions.replaceChildren(el('a', { class: 'go button', href: next }, next === '/' ? T.all : T.goOn));
      say('');
    });
  });
}

export async function pairPage(app, { passkeys }) {
  document.title = `Nedry: ${T.addHost}`;
  const link = location.hash.slice(1);
  let secret;
  try { secret = unb64(link); } catch { secret = new Uint8Array(); }
  const id = b64(await sha256(join(text.encode('nedry/v1/pair-id'), new Uint8Array(1), secret)));
  const answer = secret.length === 32 && await fetch(`/api/v1/pairings/${id}`);
  if (!answer || !answer.ok) { app.replaceChildren(bar(title(T.badLink)), section([], el('p', {}, T.badLinkHow))); return; }
  const p = await answer.json();
  const about = section([], card('', el('p', {}, T.addDevice, ' ', el('strong', {}, ...safe(p.device)), '.'), el('p', {}, T.addMeans, ' ', el('strong', {}, ...safe(p.approver)), '.')), card('claim', el('p', {}, T.addOnlyIf)));
  const heading = title('');
  heading.append(`${p.member ? T.trustOn : T.addTitle} `, ...safe(p.host), '?');
  if (!passkeys.length) {
    app.replaceChildren(bar(heading), about, section([], el('p', {}, T.firstPasskey)), el('div', { class: 'actions' }, el('a', { class: 'go button', href: `/passkey#${link}` }, T.create)));
    return;
  }
  const { button, status, say, does } = action(p.member ? T.trust : T.addHost);
  const actions = el('div', { class: 'actions' }, button);
  app.replaceChildren(bar(heading), about, actions, status);
  does(async () => {
    const signed = text.encode([location.hostname, p.host, p.token, p.approver, p.id].join('\n'));
    const { assertion, mldsa65Public } = await sign('nedry/v1/pair', signed, passkeys.map((k) => k.id));
    const passkey = { es256: passkeys.find((k) => k.id === assertion.credential_id).es256, mldsa65: b64(mldsa65Public), assertion };
    const mac = b64(await hmac(secret, text.encode([assertion.credential_id, passkey.es256, passkey.mldsa65].join('\n'))));
    const sent = await post(`/api/v1/pairings/${p.id}`, { passkey, mac });
    if (sent.status === 504 || sent.status === 404) { say(T.nobodyThere, 'bad'); button.hidden = true; return; }
    if (sent.status === 409) { say(T.nameTaken, 'bad'); return; }
    await checked(sent);
    document.body.dataset.phase = 'added';
    history.replaceState(null, '', '/pair');
    about.replaceChildren(el('p', {}, T.addedNext));
    heading.replaceChildren(...safe(p.host), ` ${T.added}`);
    actions.replaceChildren(el('a', { class: 'go button', href: '/' }, T.all));
    say('');
  });
}

/** For the settings. */
export function passkeyList(passkeys) {
  const day = (seconds) => new Date(seconds * 1000).toLocaleDateString(spanish ? 'es' : 'en', { dateStyle: 'medium' });
  const rows = passkeys.map((p) => {
    const remove = el('button', { class: 'no plain', type: 'button' }, T.remove), say = small('');
    say.setAttribute('role', 'status');
    const row = card('passkey', el('p', {}, ...safe(p.device), `, ${day(p.created_at)}`), small(p.fingerprint), remove, say);
    // Two taps, because it cannot be put back.
    remove.onclick = () => {
      remove.textContent = T.removeSure; say.textContent = T.removeMeans;
      remove.onclick = async () => {
        remove.disabled = true;
        try { await checked(await post('/api/v1/passkeys/remove', { id: p.id })); row.remove(); } catch { remove.disabled = false; say.textContent = T.failedSend; }
      };
    };
    return row;
  });
  return section(T.passkeys, ...(rows.length ? rows : [small(T.noPasskeys)]), el('a', { class: 'more', href: '/passkey' }, rows.length ? T.another : T.create));
}
