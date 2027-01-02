// The buttons of a request, and what happened with it. The same for a command and for a new policy.
import { T } from './texts.js';
import { confirmed, dangerous, way } from './confirm.js';
import { pushAddress, tidyNotifications } from './settings.js';
import { NoPrf, sign } from './sign.js';
import { clocks, lamp } from './panel.js';
import { card, el, follow, post } from './ui.js';

/** Apps such as Telegram may open links in their own browser, where passkeys do not work. */
function browserHelp() {
  const phone = /iPhone|iPad/.test(navigator.userAgent);
  return card('help', el('p', {}, T.embedded), ...(phone ? [el('a', { href: `x-safari-${location.href}` }, T.openSafari)] : []));
}

/** `start` is called when the rest of the page is there. */
export function answer({ data, bytes, request, context, phases, panel }) {
  const status = el('p', { class: 'status', role: 'status' }), help = browserHelp();
  help.hidden = Boolean(window.PublicKeyCredential);
  const approve = el('button', { class: 'go', type: 'button' }, T.approve), deny = el('button', { class: 'no', type: 'button' }, T.deny);
  const dock = el('div', { class: 'dock' });
  let phase = 'pending', from = {}, top = lamp('pending', request.expires_at, T.yourTurn);
  // This device removes its own notification, so the hub does not send it the push for the others. Answering never waits for this.
  pushAddress().then((address) => { if (address) from = { 'Nedry-Push': address }; }, () => {});
  const say = (message, kind = '') => { status.textContent = message; status.className = `status ${kind}`; };
  const lock = (on) => { approve.disabled = deny.disabled = on; };
  const show = (s) => {
    if (phase === 'pending' && s.phase !== 'pending') tidyNotifications();
    phase = s.phase;
    document.body.dataset.phase = phase;
    const open = ['pending', 'answered', 'running'].includes(phase);
    // When it expires says nothing once it is over.
    document.querySelector('#expires').hidden = !open;
    if (phase === 'pending') return;
    // The top says it, and its colour. What happened goes next to it, because there is nothing left to press.
    const now = lamp(phase);
    top.replaceWith(now);
    top = now;
    settled();
    lock(true);
    help.hidden = true;
    dock.hidden = approve.hidden = deny.hidden = true;
    top.after(status);
    if (!open) for (const f of document.querySelectorAll('.fold.first')) f.open = true;
    say(phases[phase] + (phase === 'failed' ? ` ${s.exit}.` : ''), { succeeded: 'good', denied: 'bad', rejected: 'bad', failed: 'bad' }[phase]);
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
  const settled = confirmed(approve, dangerous(request) ? way() : 'once', say, () => send(async () => {
    say(T.signing);
    const { assertion } = await sign(context, bytes, data.credentials);
    say(T.sending);
    return post(`/api/v1/requests/${request.id}/assertion`, assertion, from);
  }));
  deny.onclick = () => send(() => post(`/api/v1/requests/${request.id}/deny`, undefined, from));

  // The buttons are always in view, so they say when there is something below them that matters. Under the first fold there
  // are only details.
  const bad = panel.querySelector('.bad'), last = el('div', { class: 'end' });
  const below = el('button', { type: 'button', onclick: () => next(hides(bad) ? bad : end()) });
  // Open details are to be read too: that is how variables are shown.
  const end = () => { const fold = last.nextElementSibling; return fold?.open ? fold.lastElementChild : last; };
  const hides = (node) => Boolean(node) && node.getBoundingClientRect().bottom > dock.getBoundingClientRect().top + 8;
  // To the start of the warning. Anything else goes on by less than what is in view, however little that is, so that nothing is
  // skipped.
  const next = (node) => {
    const { top: from, bottom: to } = node.getBoundingClientRect(), edge = dock.getBoundingClientRect().top;
    const view = edge - document.querySelector('.bar').getBoundingClientRect().bottom, step = Math.max(view - 40, view / 2, 1);
    scrollBy({ top: Math.min(to - edge + 16, node === bad ? Math.max(from - 80, step) : step) });
  };
  const look = () => {
    const warning = hides(bad);
    below.hidden = !warning && !hides(end());
    below.className = `below ${warning ? 'red' : ''}`;
    below.textContent = warning ? T.warningBelow : T.moreBelow;
  };
  // Above the buttons, so that they do not move when a message comes.
  dock.append(below, status, help, el('div', { class: 'actions answer' }, deny, approve));
  const start = () => {
    panel.before(top);
    document.querySelector('.fold').before(last);
    last.nextElementSibling.addEventListener('toggle', look);
    look();
    for (const e of ['scroll', 'resize']) addEventListener(e, look, { passive: true });
    clocks(); setInterval(clocks, 1000);
    show(data);
    const stop = follow(`/r/${request.id}/stream`, (s) => { show(s); if (!['pending', 'answered', 'running'].includes(s.phase)) stop(); });
  };
  return { controls: [dock], start };
}
