// How to press Approve for something dangerous, so that nobody approves out of habit. It is a brake for the person, not a
// security check: the passkey is always asked for after it.
import { T } from './texts.js';
import { el, section, small } from './ui.js';

const WAYS = ['hold', 'twice', 'once'], HOLD = 1000, TOO_SOON = 400, FORGET = 6000;

// Warnings that make a command dangerous for any user, not only for root.
const SERIOUS = ['guardrail', 'network-exec', 'docker-privileged'];

/** The only place that says what is dangerous. New kinds of requests add their case here. */
export function dangerous(request) {
  // A new policy that gives anything to anybody. One that only takes away needs one tap.
  if (request.changes) return request.changes.some((c) => c.gain);
  // Access to a repository stays: it can always read it, and ask to push to it.
  if (request.read_key) return true;
  // A push that takes commits away from a branch, or that changes what runs with the secrets of the repository.
  // A tag usually makes a version, so it has to be of a commit that a branch shows now.
  if (request.look) return !request.look.advances || request.look.workflows || (request.branch.startsWith('refs/tags/') && !request.look.tip);
  return Boolean(request.steps) && (request.run_as === 'root' || (request.flags ?? []).some((f) => SERIOUS.includes(f)));
}

/** On this device. Without it, or with something else in it, the button has to be held. */
export function way() {
  try { const kept = localStorage.getItem('confirm'); return WAYS.includes(kept) ? kept : 'hold'; } catch { return 'hold'; }
}

export function choice() {
  const now = way();
  const option = (w) => {
    const input = el('input', { type: 'radio', name: 'confirm', value: w });
    input.checked = w === now;
    input.onchange = () => { try { localStorage.setItem('confirm', w); } catch { /* It stays as it was. */ } };
    return el('label', { class: 'card row' }, el('span', {}, T.ways[w]), input);
  };
  return section(T.confirmTitle, el('div', { class: 'ways', role: 'radiogroup', 'aria-label': T.confirmTitle }, ...WAYS.map(option)), small(T.confirmWhat));
}

/** Calls `go` when the button was pressed in the chosen way. `say` tells the person what is missing. It gives back what
 *  stops it, for when the request got its answer in another way. */
export function confirmed(button, how, say, go) {
  if (how === 'once') { button.onclick = go; return () => {}; }
  const name = el('span', {}, T.approve), hint = el('small', {}, how === 'hold' ? T.holdIt : T.pressTwice);
  button.replaceChildren(name, hint);

  let first = 0, forget;
  const calm = () => { first = 0; clearTimeout(forget); button.classList.remove('sure'); name.textContent = T.approve; say(''); };
  const twice = () => {
    if (first && performance.now() - first < TOO_SOON) return; // The same double tap.
    if (first) { calm(); go(); return; }
    first = performance.now();
    button.classList.add('sure');
    name.textContent = T.sure;
    say(T.again);
    forget = setTimeout(calm, FORGET);
  };
  // Enter that is kept down sends more clicks: they are not a second press.
  button.onkeydown = (e) => { if (e.repeat) e.preventDefault(); };
  const stop = () => { if (first) calm(); };
  if (how === 'twice') { button.onclick = twice; return stop; }

  // The browser only opens the passkey after a gesture has ended, so it is when the finger is lifted, and not at the second.
  let since = 0, full;
  const release = () => { since = 0; clearTimeout(full); button.classList.remove('holding', 'full'); name.textContent = T.approve; hint.textContent = T.holdIt; button.style.minHeight = ''; };
  button.classList.add('hold');
  button.onpointerdown = (e) => {
    // The message below stays until the finger is lifted: without it the page is shorter, and the button may move.
    if (button.disabled || !e.isPrimary || e.button) return;
    // If it is lifted outside, the button has to know too.
    button.setPointerCapture(e.pointerId);
    since = performance.now();
    // "Let go" is shorter: the button must not shrink away from the finger.
    button.style.minHeight = `${button.offsetHeight}px`;
    button.classList.add('holding');
    full = setTimeout(() => { button.classList.add('full'); name.textContent = T.letGo; hint.textContent = ''; }, HOLD);
  };
  button.onpointerup = (e) => {
    if (!since) return;
    const long = performance.now() - since >= HOLD, box = button.getBoundingClientRect();
    const inside = e.clientX >= box.left && e.clientX <= box.right && e.clientY >= box.top && e.clientY <= box.bottom;
    release();
    if (long && inside && !button.disabled) go(); else say(long ? '' : T.holdMore);
  };
  // Something of the phone, such as a call, took the finger away.
  button.onpointercancel = release;
  button.oncontextmenu = (e) => e.preventDefault();
  // A keyboard, or a program for people who cannot see or hold, only sends a click: then it is twice.
  button.onclick = (e) => { if (e.detail === 0) twice(); };
  return () => { stop(); release(); };
}
