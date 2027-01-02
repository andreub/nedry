// Creating the passkey, once for every host, and adding hosts with it.
import { T, spanish } from './texts.js';
import { NoPrf, b64, createPasskey, hmac, sha256, join, sign, unb64 } from './sign.js';
import { UNKNOWN_DEVICE, bar, card, el, post, safe, section, settingsNow, small, title } from './ui.js';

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

/** Some Android phones offer only security keys and other devices, and the browser does not tell the page why. */
function nowhereHelp() {
  if (!/Android/.test(navigator.userAgent)) return null;
  const help = card('help', el('p', {}, el('strong', {}, T.nowhere)), small(T.nowhereWhy), el('ul', { class: 'small' }, ...T.nowhereDo.map((t) => el('li', {}, t))));
  help.hidden = true;
  // Known before trying, if the phone has no screen lock.
  window.PublicKeyCredential?.isUserVerifyingPlatformAuthenticatorAvailable?.().then((can) => { if (!can) help.hidden = false; }, () => {});
  return help;
}

/**
 * A passkey that was created but not checked. The hub does not know it yet, and the browser gives its public key only once,
 * so without this it would be lost for whoever leaves in the middle. It stays on this device, and has nothing secret.
 */
const unfinished = {
  get(passkeys) {
    try {
      const p = JSON.parse(localStorage.getItem('unfinished'));
      return p?.id && p.es256 && !passkeys.some((k) => k.id === p.id) ? p : null;
    } catch { return null; }
  },
  keep(p) { try { localStorage.setItem('unfinished', JSON.stringify(p)); } catch { /* Then it has to be finished now. */ } },
  forget() { try { localStorage.removeItem('unfinished'); } catch { /* It was not there. */ } },
};

export function passkeyPage(app, { passkeys }) {
  document.title = `Nedry: ${T.create}`;
  // Whoever comes from the link of a host goes back to it.
  const next = location.hash.length > 1 ? `/pair${location.hash}` : '/';
  const { button, status, say, does } = action(T.create);
  let created;
  const steps = section([], card('', el('p', {}, T.createWhy), small(passkeys.length ? T.createStepsMore : T.createSteps)), card('claim', el('p', {}, T.createHint)));
  const heading = title(T.createTitle), actions = el('div', { class: 'actions' }, button);
  const help = nowhereHelp();
  app.replaceChildren(bar(heading), steps, actions, status, ...(help ? [help] : []));
  const create = () => does(async () => {
    // Without asking for another one, a phone that has one already says so. To change it, the old one has to be there too.
    const passkey = await createPasskey('Nedry', location.search === '?another' ? [] : passkeys.map((p) => p.id)).catch((e) => {
      if (help && e.name === 'NotAllowedError') help.hidden = false;
      throw e;
    });
    if (help) help.hidden = true;
    const p = { id: passkey.id, es256: b64(passkey.es256), at: now() };
    unfinished.keep(p);
    await check(p);
  });
  /** Checks it and takes it to the hosts, with one tap: the new passkey signs, and then the one that the hosts trust. */
  const check = async (p) => {
    created = p.id;
    const all = await settingsNow().catch(() => null), more = all && missingOn(p, all);
    document.body.dataset.phase = 'unfinished';
    heading.textContent = T.oneStep;
    steps.replaceChildren(card('', el('p', {}, T.unfinished), small(T.unfinishedWhy)),
      ...(more ? [card('', el('p', {}, `${T.useAlsoMeans} `, el('strong', {}, ...names(more.hosts)), '.'), small(T.twoUses))] : []));
    button.textContent = more ? T.checkAndUse : T.check; button.disabled = false;
    const restart = el('a', { class: 'button', href: '#' }, T.discard);
    restart.onclick = (e) => { e.preventDefault(); unfinished.forget(); location.reload(); };
    actions.replaceChildren(button, restart);
    say('');
    does(async () => {
      const { assertion, mldsa65Public } = await sign('nedry/v1/enroll', text.encode(location.hostname), [p.id]);
      const fresh = { ...p, mldsa65: b64(mldsa65Public) };
      // Right after the first one, because the browser may not allow it later without another tap. If it does not, or the
      // person says no, the new one is saved all the same and the page offers the rest.
      if (more) say(T.nowTheOld);
      const order = more && await endorse(fresh, more, all.passkeys).catch(() => null);
      await checked(await post('/api/v1/passkeys', { es256: fresh.es256, mldsa65: fresh.mldsa65, assertion }));
      unfinished.forget();
      await spread(order ? await send(order).catch(() => []) : []);
    });
  };
  const left = unfinished.get(passkeys);
  if (left) check(left); else create();

  const done = (...what) => {
    document.body.dataset.phase = 'created';
    heading.textContent = T.created;
    steps.replaceChildren(...what);
    actions.replaceChildren(el('a', { class: 'go button', href: next }, next === '/' ? T.all : T.goOn));
    say('');
  };
  /** The last step: the hosts that trust another passkey of this person get this one too, with one signature of that one. */
  async function spread(taken = []) {
    const now = await settingsNow().catch(() => null), p = now?.passkeys.find((k) => k.id === created);
    const more = p && missingOn(p, now);
    const off = p ? now.hosts.filter((h) => !h.connected && h.passkeys?.length && !h.passkeys.includes(p.id)) : [];
    const later = off.length ? [el('p', {}, `${T.spreadLater} `, ...names(off), '.')] : [];
    if (!more) {
      done(el('p', {}, ...(taken.length ? [`${T.worksOn} `, ...names(taken), '.'] : [next === '/' ? T.createdNext : T.createdBack])), ...later);
      return;
    }
    document.body.dataset.phase = 'spread';
    heading.textContent = T.spread;
    steps.replaceChildren(card('', el('p', {}, `${T.useAlsoMeans} `, el('strong', {}, ...names(more.hosts)), '.'), small(T.spreadWith)), ...later);
    button.textContent = T.spreadDo; button.disabled = false;
    actions.replaceChildren(button, el('a', { class: 'button', href: next }, T.notNow));
    say('');
    does(async () => {
      const took = await accept(p, more, now.passkeys);
      if (!took.length) { button.disabled = false; say(T.tookNone, 'bad'); return; }
      await spread([...taken, ...took]);
    });
  }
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
  const about = section([], card('', el('p', {}, ...(p.device === UNKNOWN_DEVICE ? [T.noDevice] : [T.addDevice, ' ', el('strong', {}, ...safe(p.device)), '.'])), el('p', {}, T.addMeans, ' ', el('strong', {}, ...safe(p.approver)), '.')), card('claim', el('p', {}, T.addOnlyIf)));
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
    if (sent.status === 202) { say(T.lookThere, 'bad'); button.hidden = true; return; }
    if (sent.status === 409) { say(T.nameTaken, 'bad'); return; }
    if (sent.status === 422) { say(T.hostRefused, 'bad'); button.hidden = true; return; }
    await checked(sent);
    const same = sent.status === 208;
    document.body.dataset.phase = same ? 'known' : 'added';
    history.replaceState(null, '', '/pair');
    about.replaceChildren(el('p', {}, same ? T.knownNext : T.addedNext));
    heading.replaceChildren(...safe(p.host), ` ${same ? T.known : T.added}`);
    actions.replaceChildren(el('a', { class: 'go button', href: '/' }, T.all));
    say('');
  });
}

/** What a passkey signs about the settings, with its public keys. `ids` are the ones that may do it. */
async function proof(context, parts, ids, passkeys) {
  const { assertion, mldsa65Public } = await sign(context, text.encode([location.hostname, ...parts].join('\n')), ids);
  return { es256: passkeys.find((k) => k.id === assertion.credential_id).es256, mldsa65: b64(mldsa65Public), assertion };
}
const now = () => Math.floor(Date.now() / 1000);

/** The connected hosts that do not have `p` yet and trust another one of these, and which ones can sign for it. */
function missingOn(p, { hosts, passkeys }) {
  const others = passkeys.filter((k) => k.id !== p.id).map((k) => k.id);
  const missing = hosts.filter((h) => h.connected && !h.passkeys?.includes(p.id) && h.passkeys?.some((id) => others.includes(id)));
  return missing.length ? { hosts: missing, able: others.filter((id) => missing.some((h) => h.passkeys.includes(id))) } : null;
}
/** One of those passkeys accepts `p`. */
async function endorse(p, { able }, passkeys) {
  const at = now(), by = await proof('nedry/v1/trust', [p.id, p.es256, p.mldsa65, at], able, passkeys);
  // The hub puts there what it has of the new one: from here it only needs which one it is.
  return { passkey: { es256: p.es256, mldsa65: p.mldsa65, assertion: { ...by.assertion, credential_id: p.id } }, at, by };
}
/** Returns the hosts that took it. */
async function send(order) {
  const answer = await post('/api/v1/passkeys/trust', order);
  await checked(answer);
  return answer.json();
}
const accept = async (p, more, passkeys) => send(await endorse(p, more, passkeys));

/** A button that explains first, and does it on the second tap. `work` returns what to say if it is not over. */
function twice(label, sure, means, work) {
  const button = el('button', { class: 'no plain', type: 'button' }, label), say = small('');
  say.setAttribute('role', 'status');
  button.onclick = () => {
    button.textContent = sure; say.textContent = means;
    button.onclick = async () => {
      button.disabled = true; say.textContent = T.signing;
      try { say.textContent = (await work()) ?? ''; } catch (e) { say.textContent = explain(e); }
      button.disabled = false;
    };
  };
  return [button, say];
}
const names = (hosts) => safe(hosts.map((h) => h.name ?? h).join(', '));

/** The hosts that still have to forget a passkey that was removed. */
const leftOver = ({ device, waiting, refused }) => card('', el('p', {}, el('strong', {}, ...safe(device)), ` ${T.removed}.`),
  ...(waiting.length ? [small(`${T.stillOn} `, ...names(waiting), `. ${T.whenBack}`)] : []),
  ...(refused.length ? [small(`${T.byHand} `, ...names(refused), ': sudo nedry approver list')] : []));

/** For the settings: where each host is, who can approve there, and a way out. */
export function hostList(hosts, passkeys, again, version) {
  const here = new Set(passkeys.map((p) => p.id));
  const rows = hosts.map((h) => {
    const nobody = h.passkeys?.length === 0, broken = { too_old: T.tooOld, too_new: T.tooNew }[h.fit], attention = nobody || broken || h.differs;
    // One that the host trusts. If it trusts none of these, any of them.
    const able = passkeys.filter((p) => h.passkeys?.includes(p.id)), ids = (able.length ? able : passkeys).map((p) => p.id);
    // Closed, unless there is something to do: most of the time only the state matters.
    const row = el('details', { class: `card host${attention ? ' nobody' : ''}`, 'data-name': h.name, ...(attention ? { open: '' } : {}) },
      el('summary', { class: 'top' }, el('span', {}, ...safe(h.name)), el('span', { class: 'state' }, broken ? T.notCompatible : nobody ? T.nobody : h.differs ? T.differs : h.connected ? T.connected : T.notConnected)));
    if (h.version) row.append(small('Nedry ', ...safe(h.version), h.fit === 'older' ? `. ${T.older}` : ''));
    if (broken) row.append(small(broken));
    if (h.differs) row.append(small(T.differsHow));
    const on = passkeys.filter((p) => h.passkeys?.includes(p.id));
    if (on.length) row.append(small(`${T.approvesHere} `, ...names(on.map((p) => p.device))));
    if (nobody) row.append(small(T.nobodyHow), el('code', { class: 'command' }, 'sudo nedry approver add admin'));
    else if (h.passkeys && !h.passkeys.some((id) => here.has(id))) row.append(small(T.otherHub));
    if (h.policy) row.append(el('a', { class: 'button no plain', href: `/policy/${encodeURIComponent(h.name)}` }, h.differs ? T.seeDiffers : T.policy));
    if (ids.length) row.append(...twice(T.removeHost, T.removeHostSure, T.removeHostMeans, async () => {
      const at = now();
      await checked(await post('/api/v1/hosts/remove', { host: h.name, at, by: await proof('nedry/v1/remove-host', [h.name, at], ids, passkeys) }));
      await again();
    }));
    return row;
  });
  return section(T.hosts, ...(version ? [small(T.hubHas(version))] : []), ...(rows.length ? rows : [small(T.noHosts)]), ...(rows.length && !passkeys.length ? [small(T.removeNeeds)] : []));
}

/** For the settings. */
export function passkeyList(passkeys, removals, hosts, again) {
  const day = (seconds) => new Date(seconds * 1000).toLocaleString(spanish ? 'es' : 'en', { dateStyle: 'medium', timeStyle: 'short' });
  const left = el('div', { class: 'left' }, ...removals.map(leftOver)), done = small('');
  done.setAttribute('role', 'status');
  done.classList.add('gone');
  const rows = passkeys.map((p, place) => {
    const on = hosts.filter((h) => h.passkeys?.includes(p.id)), last = on.filter((h) => h.passkeys.length === 1);
    const row = card('passkey', el('p', {}, ...safe(p.device), `, ${day(p.created_at)}`), small(p.fingerprint),
      small(on.length ? `${T.worksOn} ` : T.worksNowhere, ...names(on)));
    const more = missingOn(p, { hosts, passkeys });
    if (more) row.append(...twice(T.useAlso, T.useAlsoSure, `${T.useAlsoMeans} ${more.hosts.map((h) => h.name).join(', ')}. ${T.useAlsoWith}`, async () => {
      if (!(await accept(p, more, passkeys)).length) return T.tookNone;
      await again();
    }));
    if (last.length) { row.append(small(`${T.onlyOne} `, ...names(last), `. ${T.onlyOneHow}`)); return row; }
    // This passkey or an older one, so that nobody can create theirs and remove yours with it.
    row.append(...twice(T.remove, T.removeSure, T.removeMeans, async () => {
      const by = await proof('nedry/v1/forget', [p.id, p.created_at], passkeys.slice(0, place + 1).map((k) => k.id), passkeys);
      const answer = await post('/api/v1/passkeys/remove', { id: p.id, created_at: p.created_at, by });
      if (answer.status === 409) return T.onlyOneNow;
      await checked(answer);
      const still = await answer.json();
      await again(still.length ? '' : `${p.device} ${T.removed}. ${T.everywhere}`);
    }));
    return row;
  });
  const half = unfinished.get(passkeys);
  if (half) {
    const discard = el('button', { class: 'no plain', type: 'button' }, T.discard);
    discard.onclick = () => { unfinished.forget(); again(T.discarded).catch(() => {}); };
    rows.push(card('half', el('p', {}, el('strong', {}, T.half), ` ${day(half.at)}`), small(T.unfinishedWhy), el('a', { class: 'go button', href: '/passkey' }, T.finish), discard));
  }
  return section(T.passkeys, ...(rows.length ? rows : [small(T.noPasskeys)]), done, left, ...(half ? [] : [el('a', { class: 'more', href: passkeys.length ? '/passkey?another' : '/passkey' }, passkeys.length ? T.another : T.create)]));
}
