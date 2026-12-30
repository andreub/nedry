// The buttons of a request, and what happened with it. The same for a command and for a new policy.
import { T } from './texts.js';
import { confirmed, dangerous, way } from './confirm.js';
import { pushAddress, tidyNotifications } from './settings.js';
import { NoPrf, sign } from './sign.js';
import { TONE, card, el, follow, post } from './ui.js';

/** Apps such as Telegram may open links in their own browser, where passkeys do not work. */
function browserHelp() {
  const phone = /iPhone|iPad/.test(navigator.userAgent);
  return card('help', el('p', {}, T.embedded), ...(phone ? [el('a', { href: `x-safari-${location.href}` }, T.openSafari)] : []));
}

/** `start` is called when the rest of the page is there. */
export function answer({ data, bytes, request, context, phases, header, top, clock, wants, wanted = T.wanted }) {
  const status = el('p', { class: 'status', role: 'status' }), help = browserHelp();
  help.hidden = Boolean(window.PublicKeyCredential);
  const approve = el('button', { class: 'go', type: 'button' }, T.approve), deny = el('button', { class: 'no', type: 'button' }, T.deny);
  let phase = 'pending', from = {};
  // This device removes its own notification, so the hub does not send it the push for the others. Answering never waits for this.
  pushAddress().then((address) => { if (address) from = { 'Nedry-Push': address }; }, () => {});
  const say = (message, kind = '') => { status.textContent = message; status.className = `status ${kind}`; };
  const lock = (on) => { approve.disabled = deny.disabled = on; };
  const show = (s) => {
    if (phase === 'pending' && s.phase !== 'pending') tidyNotifications();
    phase = s.phase;
    document.body.dataset.phase = phase;
    header.className = `ask ${TONE[phase]}`;
    if (phase === 'pending') return;
    settled();
    // The top says it too: on a finished request it must not look as if an answer were missing.
    top.textContent = `${T.short[phase]} ${T.inHost}`;
    clock.textContent = '';
    if (!['answered', 'running'].includes(phase)) wants.textContent = wanted;
    lock(true);
    help.hidden = true;
    approve.hidden = deny.hidden = !['answered', 'running'].includes(phase);
    say(phases[phase] + (phase === 'failed' ? ` ${s.exit}.` : ''), { yes: 'good', no: 'bad' }[TONE[phase]]);
  };
  const refused = (statusCode) => { lock(statusCode === 409); say({ 409: T.already, 503: T.offline, 404: T.gone }[statusCode] ?? T.failedSend, 'bad'); };
  const send = async (work) => {
    lock(true);
    try { const answer = await work(); if (!answer.ok) refused(answer.status); } catch (e) {
      if (phase !== 'pending') return;
      lock(false);
      help.hidden = false;
      say(e instanceof NoPrf ? T.noPrf : e.name === 'NotAllowedError' || e.name === 'AbortError' ? T.cancelled : T.failedSend, 'bad');
    }
  };
  // A new policy already shows what it gives and takes, and asks to compare it: one tap.
  const settled = confirmed(approve, dangerous(request) ? way() : 'once', say, () => send(async () => {
    say(T.signing);
    const { assertion } = await sign(context, bytes, data.credentials);
    say(T.sending);
    return post(`/api/v1/requests/${request.id}/assertion`, assertion, from);
  }));
  deny.onclick = () => send(() => post(`/api/v1/requests/${request.id}/deny`, undefined, from));

  // Only for display: the host decides with its own clock.
  const tick = () => {
    const left = Math.max(0, request.expires_at - Math.floor(Date.now() / 1000));
    clock.textContent = phase !== 'pending' ? '' : left ? `${Math.floor(left / 60)}:${String(left % 60).padStart(2, '0')}` : T.expiredNow;
  };
  const start = () => {
    tick(); setInterval(tick, 1000);
    show(data);
    const stop = follow(`/r/${request.id}/stream`, (s) => { show(s); if (!['pending', 'answered', 'running'].includes(s.phase)) stop(); });
  };
  return { controls: [el('div', { class: 'actions answer' }, deny, approve), status, help], start };
}
