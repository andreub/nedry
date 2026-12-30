/* Nedry project page: tabs, copy buttons and the approval simulation.
   Every visible string comes from the page (labels in attributes, the JSON in
   #sim-data), so the same script serves the English and the Spanish page.
   Without JavaScript the page keeps all its information; only the simulation
   and the tab switching are missing. */
(function () {
  'use strict';

  var root = document.documentElement;
  root.classList.remove('no-js');
  root.classList.add('js');

  var reduceMotion = !!(window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches);

  function $(id) { return document.getElementById(id); }
  function all(selector, context) {
    return Array.prototype.slice.call((context || document).querySelectorAll(selector));
  }
  // Replaces {name} placeholders in a text taken from the page.
  function fill(text, values) {
    return text.replace(/\{(\w+)\}/g, function (_, key) {
      return values[key] !== undefined ? String(values[key]) : '';
    });
  }

  // Tabs with roving tabindex, arrow keys, Home and End.
  // hidePanels: hide the panels of the inactive tabs (each tab's aria-controls).
  function initTabs(list, options) {
    var opts = options || {};
    var tabs = all('[role="tab"]', list);

    function select(tab, moveFocus) {
      tabs.forEach(function (t) {
        var on = t === tab;
        t.setAttribute('aria-selected', on ? 'true' : 'false');
        t.setAttribute('tabindex', on ? '0' : '-1');
        if (opts.hidePanels) {
          var panel = $(t.getAttribute('aria-controls'));
          if (panel) { panel.hidden = !on; }
        }
      });
      if (moveFocus) { tab.focus(); }
      if (opts.onSelect) { opts.onSelect(tab); }
    }

    tabs.forEach(function (tab, i) {
      tab.addEventListener('click', function () { select(tab, false); });
      tab.addEventListener('keydown', function (event) {
        var next = null;
        if (event.key === 'ArrowRight') { next = (i + 1) % tabs.length; }
        else if (event.key === 'ArrowLeft') { next = (i - 1 + tabs.length) % tabs.length; }
        else if (event.key === 'Home') { next = 0; }
        else if (event.key === 'End') { next = tabs.length - 1; }
        if (next !== null) {
          event.preventDefault();
          select(tabs[next], true);
        }
      });
    });

    var start = tabs.filter(function (t) { return t.getAttribute('aria-selected') === 'true'; })[0] || tabs[0];
    if (start) { select(start, false); }
  }

  // Copy buttons: data-copy holds the id of the element with the text.
  function fallbackCopy(element) {
    var range = document.createRange();
    range.selectNodeContents(element);
    var selection = window.getSelection();
    selection.removeAllRanges();
    selection.addRange(range);
    try { return document.execCommand('copy'); } catch (e) { return false; }
  }

  all('[data-copy]').forEach(function (button) {
    var label = button.getAttribute('data-label') || button.textContent;
    var done = button.getAttribute('data-done') || label;
    var timer = null;

    function showDone() {
      button.textContent = done;
      clearTimeout(timer);
      timer = setTimeout(function () { button.textContent = label; }, 2000);
    }

    button.addEventListener('click', function () {
      var source = $(button.getAttribute('data-copy'));
      if (!source) { return; }
      var text = source.textContent;
      if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(text).then(showDone, function () {
          if (fallbackCopy(source)) { showDone(); }
        });
      } else if (fallbackCopy(source)) {
        showDone();
      }
    });
  });

  // Hero tabs: "try it" and "install".
  var heroTabs = $('hero-tabs');
  if (heroTabs) { initTabs(heroTabs, { hidePanels: true }); }

  // Threat tabs: mark the piece the attacker holds in the diagram.
  var flow = document.querySelector('.flow');
  var attackTabs = $('attack-tabs');
  if (attackTabs && flow) {
    initTabs(attackTabs, {
      hidePanels: true,
      onSelect: function (tab) {
        var taken = tab.getAttribute('data-taken');
        all('li', flow).forEach(function (li) {
          li.classList.toggle('is-taken', li.getAttribute('data-node') === taken);
        });
      }
    });
  }

  // The approval simulation.
  function initSimulation(data) {
    var t = data.texts;
    var scenarios = data.scenarios;
    var term = $('term');
    var statusEl = $('sim-status');
    var phone = $('phone');
    var chip = $('ph-state');
    var btnApprove = $('btn-approve');
    var btnDeny = $('btn-deny');
    var btnReplay = $('btn-replay');
    var fields = {};
    all('[data-field]', phone).forEach(function (node) {
      fields[node.getAttribute('data-field')] = node;
    });

    var TOTAL = 300; // a request lives 5 minutes
    var current = 0;
    var state = 'pending';
    var remaining = TOTAL;
    var ticker = null;
    var timers = [];

    function format(seconds) {
      var m = Math.floor(seconds / 60);
      var s = seconds % 60;
      return m + ':' + (s < 10 ? '0' : '') + s;
    }

    function clearTimers() {
      timers.forEach(function (id) { clearTimeout(id); });
      timers = [];
    }

    function stopTicker() {
      if (ticker !== null) { clearInterval(ticker); ticker = null; }
    }

    function addLine(text, kind) {
      var p = document.createElement('p');
      p.className = 'term-line' + (kind ? ' ' + kind : '');
      p.textContent = text;
      term.appendChild(p);
      term.scrollTop = term.scrollHeight;
    }

    // Prints lines one by one (all at once with reduced motion), then calls done.
    function printLines(lines, done) {
      var i = 0;
      function step() {
        addLine(lines[i].text, lines[i].kind);
        i += 1;
        if (i >= lines.length) {
          if (done) { done(); }
          return;
        }
        if (reduceMotion) { step(); } else { timers.push(setTimeout(step, 400)); }
      }
      if (lines.length) { step(); } else if (done) { done(); }
    }

    function setState(next) {
      state = next;
      calm();
      phone.setAttribute('data-state', next);
      chip.textContent = t.state[next];
      btnApprove.disabled = next !== 'pending';
      btnDeny.disabled = next !== 'pending';
      fields.countdown.hidden = next !== 'pending';
    }

    function tick() {
      if (state !== 'pending') { return; }
      remaining -= 1;
      if (remaining <= 0) {
        remaining = 0;
        fields.countdown.textContent = fill(t.left, { t: format(remaining) });
        expire();
        return;
      }
      fields.countdown.textContent = fill(t.left, { t: format(remaining) });
    }

    function reset(index) {
      clearTimers();
      stopTicker();
      current = index;
      var s = scenarios[index];
      term.textContent = '';
      addLine('$ nedry run ' + (s.runAs === 'root' ? '' : '--as ' + s.runAs + ' ') + '--reason "' + s.reason + '" -- ' + s.argv, 'cmd');
      addLine('nedry: waiting for approval, code ' + s.code, 'dim');
      addLine('nedry: https://nedry.example.com/r/' + s.code, 'dim');
      fields.host.textContent = s.host;
      fields.who.textContent = s.who;
      fields.runAs.textContent = s.runAs;
      fields.argv.textContent = s.argv;
      fields.reason.textContent = s.reason;
      fields.flags.textContent = s.flags;
      fields.code.textContent = s.code;
      $('ph-note').textContent = held() ? t.noteRoot : t.noteOther;
      remaining = TOTAL;
      fields.countdown.textContent = fill(t.left, { t: format(remaining) });
      setState('pending');
      statusEl.textContent = t.idle;
      ticker = setInterval(tick, 1000);
    }

    function approve() {
      if (state !== 'pending') { return; }
      stopTicker();
      setState('approved');
      var s = scenarios[current];
      var first = t.approvedMsg + ' ' + fill(t.runs, { u: s.runAs });
      statusEl.textContent = first;
      var lines = [];
      s.output.forEach(function (line) { lines.push({ text: line, kind: '' }); });
      lines.push({ text: '$ echo $?', kind: 'cmd' }, { text: String(s.exit), kind: 'ok' });
      printLines(lines);
    }

    function deny() {
      if (state !== 'pending') { return; }
      stopTicker();
      setState('denied');
      statusEl.textContent = t.deniedMsg;
      printLines([{ text: 'nedry: denied', kind: 'no' }]);
    }

    function expire() {
      stopTicker();
      setState('expired');
      statusEl.textContent = t.expiredMsg;
      printLines([{ text: 'nedry: expired', kind: 'dim' }]);
    }

    // As in the real page: what runs as root is approved by holding the button for a second.
    var HOLD = 1000;
    var since = 0;
    var full = null;
    var asked = 0;

    function label(name, hint) {
      btnApprove.textContent = name;
      if (hint) {
        var small = document.createElement('small');
        small.textContent = hint;
        btnApprove.appendChild(small);
      }
    }

    function held() { return scenarios[current].runAs === 'root'; }

    function calm() {
      since = 0;
      asked = 0;
      clearTimeout(full);
      btnApprove.classList.remove('holding');
      btnApprove.style.minHeight = '';
      btnApprove.classList.toggle('hold', held());
      label(t.approve, held() ? t.holdIt : '');
    }

    btnApprove.addEventListener('pointerdown', function (event) {
      if (!held() || state !== 'pending' || !event.isPrimary || event.button) { return; }
      calm();
      btnApprove.setPointerCapture(event.pointerId);
      // "let go" is shorter: the button must not shrink away from the finger.
      btnApprove.style.minHeight = btnApprove.offsetHeight + 'px';
      since = performance.now();
      btnApprove.classList.add('holding');
      full = setTimeout(function () { label(t.letGo, ''); }, HOLD);
    });
    btnApprove.addEventListener('pointerup', function (event) {
      if (!since) { return; }
      var long = performance.now() - since >= HOLD;
      var box = btnApprove.getBoundingClientRect();
      var inside = event.clientX >= box.left && event.clientX <= box.right && event.clientY >= box.top && event.clientY <= box.bottom;
      calm();
      if (long && inside) { approve(); } else { statusEl.textContent = long ? t.idle : t.holdMore; }
    });
    btnApprove.addEventListener('pointercancel', calm);
    btnApprove.addEventListener('contextmenu', function (event) { if (held()) { event.preventDefault(); } });
    // Enter that is kept down is not a second press.
    btnApprove.addEventListener('keydown', function (event) { if (event.repeat) { event.preventDefault(); } });
    // A keyboard only sends a click, so there it is twice.
    btnApprove.addEventListener('click', function (event) {
      if (!held()) { approve(); return; }
      if (event.detail !== 0 || state !== 'pending') { return; }
      if (asked) { approve(); return; }
      asked = 1;
      label(t.sure, '');
      statusEl.textContent = t.again;
    });
    btnDeny.addEventListener('click', deny);
    btnReplay.addEventListener('click', function () { reset(current); });

    initTabs($('sim-tabs'), {
      hidePanels: false,
      onSelect: function (tab) { reset(Number(tab.getAttribute('data-index'))); }
    });
  }

  // Changing the policy. The changes in the page are the ones that the host computes: a test of nedry-policy compares them.
  function initPolicy(data) {
    var t = data.texts;
    var term = $('pol-term');
    var phone = $('pol-phone');
    var approve = $('pol-approve');
    var deny = $('pol-deny');
    var current = 0;

    function line(text, kind) {
      var p = document.createElement('p');
      p.className = 'term-line' + (kind ? ' ' + kind : '');
      p.textContent = text;
      term.appendChild(p);
    }

    function setState(state) {
      phone.setAttribute('data-state', state);
      $('pol-state').textContent = t.state[state];
      approve.disabled = deny.disabled = state !== 'pending';
      $('pol-status').textContent = state === 'pending' ? t.idle : t[state];
    }

    // The lines of the file that change. The longest part that both share stays out.
    function showDiff(file, before, after) {
      if (before === after) { return; }
      var a = before.trim().split('\n');
      var b = after.trim().split('\n');
      var same = a.concat('').map(function () { return b.concat('').map(function () { return 0; }); });
      var i;
      var j;
      for (i = a.length - 1; i >= 0; i -= 1) {
        for (j = b.length - 1; j >= 0; j -= 1) {
          same[i][j] = a[i] === b[j] ? same[i + 1][j + 1] + 1 : Math.max(same[i + 1][j], same[i][j + 1]);
        }
      }
      line(file, 'dim');
      i = 0;
      j = 0;
      while (i < a.length || j < b.length) {
        if (i < a.length && j < b.length && a[i] === b[j]) {
          i += 1;
          j += 1;
        } else if (j === b.length || (i < a.length && same[i + 1][j] >= same[i][j + 1])) {
          line('- ' + a[i], 'no');
          i += 1;
        } else {
          line('+ ' + b[j], 'ok');
          j += 1;
        }
      }
    }

    function list(id, changes, empty) {
      var ul = $(id);
      ul.textContent = '';
      (changes.length ? changes : [null]).forEach(function (c) {
        var li = document.createElement('li');
        li.textContent = c ? fill(t[c.kind], c) : empty;
        if (!c) { li.className = 'none'; }
        ul.appendChild(li);
      });
    }

    function reset(index) {
      current = index;
      var s = data.scenarios[index];
      term.textContent = '';
      showDiff('policy.yaml', data.policy, s.policy);
      list('pol-gains', s.changes.filter(function (c) { return c.gain; }), t.none);
      list('pol-losses', s.changes.filter(function (c) { return !c.gain; }), t.noLoss);
      setState('pending');
    }

    function answer(state) {
      if (phone.getAttribute('data-state') !== 'pending') { return; }
      setState(state);
      line('$ nedry whoami', 'cmd');
      line(data.scenarios[current][state === 'approved' ? 'after' : 'before'], '');
      term.scrollTop = term.scrollHeight;
    }

    approve.addEventListener('click', function () { answer('approved'); });
    deny.addEventListener('click', function () { answer('denied'); });
    $('pol-replay').addEventListener('click', function () { reset(current); });
    initTabs($('pol-tabs'), {
      hidePanels: false,
      onSelect: function (tab) { reset(Number(tab.getAttribute('data-index'))); }
    });
  }

  var policyData = $('pol-data');
  if ($('pol') && policyData) { initPolicy(JSON.parse(policyData.textContent)); }

  var simData = $('sim-data');
  if ($('sim') && simData) {
    initSimulation(JSON.parse(simData.textContent));
  }
})();
