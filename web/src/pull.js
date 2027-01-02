// Pull down to load the page again. An installed app has no button for it, and no gesture of the browser on an iPhone.
import { T } from './texts.js';
import { busy, el } from './ui.js';

const ENOUGH = 70, FURTHEST = 100, SEEN = 500, PATIENCE = 10000, READ = 4000;

/** If a finger that starts on `node` moves something else: a box of its own, or the buttons of a request. */
function taken(node) {
  if (node.closest?.('textarea, input, .dock')) return true;
  for (let n = node; n && n !== document.body && n !== document.documentElement; n = n.parentElement) if (n.scrollTop > 0) return true;
  return false;
}

export function pullToReload() {
  const text = el('span', { role: 'status' }), sign = el('div', { class: 'pull' }, el('span', { class: 'ring', 'aria-hidden': 'true' }), text);
  document.body.append(sign);
  let from = null, far = 0, loading = false, later;
  const show = (state, says = '') => { clearTimeout(later); sign.dataset.state = state; text.textContent = says; };
  const place = (by) => { far = by; sign.style.setProperty('--far', `${by}px`); sign.style.setProperty('--part', Math.min(by / ENOUGH, 1)); };
  const away = () => { from = null; place(0); show(''); };

  const load = async () => {
    loading = true;
    place(ENOUGH);
    show('loading', T.loading);
    try {
      // First if the hub answers: without it, the page that is here is better than an error of the browser without a way back.
      await Promise.all([fetch(location.pathname + location.search, { cache: 'no-store', signal: AbortSignal.timeout(PATIENCE) }), new Promise((r) => setTimeout(r, SEEN))]);
      // Somebody started to answer meanwhile.
      if (busy()) { loading = false; away(); return; }
      location.reload();
    } catch {
      loading = false;
      show('lost', T.notLoaded);
      later = setTimeout(away, READ);
    }
  };

  addEventListener('touchstart', (e) => {
    if (loading) return;
    if (from) { away(); return; } // A second finger.
    if (e.touches.length === 1 && scrollY <= 0 && !busy() && !taken(e.target)) from = { x: e.touches[0].clientX, y: e.touches[0].clientY, pulls: false };
  }, { passive: true });
  // Not passive: it takes the place of the gesture of the browser, or there would be two.
  addEventListener('touchmove', (e) => {
    if (!from) return;
    const down = e.touches[0].clientY - from.y, side = Math.abs(e.touches[0].clientX - from.x);
    if (!from.pulls) {
      if (down <= side || !e.cancelable || !getSelection().isCollapsed) { from = null; return; }
      from.pulls = true;
      show('pulling');
    }
    if (e.cancelable) e.preventDefault();
    // Slower than the finger, so that it is not done without wanting to.
    place(Math.min(Math.max(down, 0) / 2, FURTHEST));
  }, { passive: false });
  addEventListener('touchend', () => {
    if (!from) return;
    const go = from.pulls && far >= ENOUGH && !busy();
    from = null;
    if (go) load(); else if (!loading) away();
  });
  addEventListener('touchcancel', () => { if (from) away(); });
}
