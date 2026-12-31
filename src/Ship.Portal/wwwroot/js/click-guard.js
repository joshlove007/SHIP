// SHIP inside a portal's frame: a guard against clicks a portal could steer (clickjacking) on the buttons that change a
// password, an authenticator, recovery details, an account or Settings, marked data-guard. Inside a frame, a click on one
// only goes through when the browser says a person made it (isTrusted, from a pointer or the keyboard), this page has the
// focus, and the button has been visible for at least half a second. Otherwise the click is stopped before Blazor sees it,
// and "Click again to confirm" appears near the button, clear of every guarded one: v2 counts anything drawn over a button,
// this note included, or over the room its shadow takes, as covering it. Top-level pages load none of this.
//
// Visible means the whole button in view (a portal can't clip it to a sliver) and, with IntersectionObserver v2
// (trackVisibility, Chromium), not covered, faded or transformed by anything, the portal's page included. Where the browser
// doesn't have v2 (Firefox, Safari), only on screen with the tab showing,
// which a portal could fake by covering the frame, so there (Dock 1.1 §12.2) the click also waits for the person to
// confirm it's them: a code from their authenticator app, or their current password (the live page asks, FramedBar). A
// button whose form already proves who's there (data-guard-proof: a current password, a recovery step, a set-password
// link, registration), pages nobody is signed in to, and the confirmation's own button are spared that.
(() => {
  const root = document.documentElement;
  if (root.dataset.shipEmbed !== 'framed' || window.top === window.self) {
    return;
  }

  const MIN_VISIBLE_MS = 500;
  // Fully in view, allowing for sub-pixel rounding; observed as the button crosses into and out of that.
  const FULL_RATIO = 0.99;
  const THRESHOLDS = [0, FULL_RATIO, 1];
  const NOTE_MS = 6000;
  // How far the note stays from any guarded button: more than the furthest a button's shadow or focus ring reaches.
  const CLEAR_PX = 24;
  const NOTE_TEXT = 'Click again to confirm';
  const STEP_UP_TEXT = 'Confirm it\'s you to go on';
  const NOT_READY_TEXT = 'Try again in a moment';
  const states = new WeakMap();
  const watched = new WeakSet();
  const now = () => Date.now();
  const tabShowing = () => document.visibilityState !== 'hidden';

  // Whether this browser reports real visibility (IntersectionObserver v2). Without it every guarded click steps up.
  const tracksVisibility = typeof IntersectionObserverEntry === 'function' && !!IntersectionObserverEntry.prototype &&
    'isVisible' in IntersectionObserverEntry.prototype;

  // Per button: whether the browser last said it's visible (v2) or on screen (v1), and since when it has been, tab showing.
  const state = (element) => {
    let value = states.get(element);
    if (!value) {
      value = { shown: false, since: null };
      states.set(element, value);
    }

    return value;
  };
  const settle = (value) => {
    if (value.shown && tabShowing()) {
      if (value.since === null) {
        value.since = now();
      }
    } else {
      value.since = null;
    }
  };

  let observer = null;
  if (typeof IntersectionObserver === 'function') {
    const seen = (entries) => {
      for (const entry of entries) {
        const value = state(entry.target);
        // v2 says whether anything covers, fades or transforms it; v1 only whether it's on screen. Either way the whole button
        // must be in view (a sliver of it clipped out by the portal shows no label), with room for sub-pixel rounding.
        const whole = entry.isIntersecting === true && typeof entry.intersectionRatio === 'number' && entry.intersectionRatio >= FULL_RATIO;
        value.shown = whole && (tracksVisibility && typeof entry.isVisible === 'boolean' ? entry.isVisible : true);
        settle(value);
      }
    };
    try {
      observer = new IntersectionObserver(seen, { trackVisibility: true, delay: 100, threshold: THRESHOLDS });
    } catch {
      observer = new IntersectionObserver(seen, { threshold: THRESHOLDS });
    }
  }

  let note = null;
  let hideNote = null;
  const clearNote = () => {
    if (note) {
      note.hidden = true;
      note.textContent = '';
    }

    clearTimeout(hideNote);
  };
  // Asks the browser for a fresh reading of a button that isn't counted as visible, so one that's in plain sight again
  // never stays refused for want of an update. Only the browser's answer counts, and the half second starts over with it.
  const recheck = (element) => {
    if (observer && typeof observer.unobserve === 'function' && watched.has(element) && state(element).since === null) {
      observer.unobserve(element);
      observer.observe(element);
    }
  };

  // Buttons appear and go as Blazor renders; each is watched from when it's first seen.
  const watch = () => {
    for (const element of document.querySelectorAll('[data-guard]')) {
      if (watched.has(element)) {
        continue;
      }

      watched.add(element);
      // It may have appeared under the note.
      clearNote();
      if (observer) {
        observer.observe(element);
      } else {
        // Nothing can say whether it's on screen: from when it appeared, with the tab showing.
        const value = state(element);
        value.shown = true;
        settle(value);
      }
    }
  };

  document.addEventListener('visibilitychange', () => {
    for (const element of document.querySelectorAll('[data-guard]')) {
      settle(state(element));
    }
  });

  // Below the button, or above or beside it, or else at the bottom or top of the frame: wherever it's clear of every
  // guarded button. With nowhere clear it goes out of sight, where screen readers still announce it.
  const place = (element) => {
    if (typeof element.getBoundingClientRect !== 'function') {
      return;
    }

    note.style.top = '0px';
    note.style.left = '0px';
    const rect = element.getBoundingClientRect();
    const { width, height } = note.getBoundingClientRect();
    const maxLeft = window.innerWidth - width - 8;
    const maxTop = window.innerHeight - height - 8;
    const left = Math.max(8, Math.min(rect.left, maxLeft));
    const guarded = [...document.querySelectorAll('[data-guard]')].map((other) => other.getBoundingClientRect())
      .filter((other) => other.width > 0 && other.height > 0);
    const clear = ([x, y]) => x >= 8 && y >= 8 && x <= maxLeft && y <= maxTop && guarded.every((other) =>
      x + width <= other.left - CLEAR_PX || x >= other.right + CLEAR_PX || y + height <= other.top - CLEAR_PX || y >= other.bottom + CLEAR_PX);
    const [x, y] = [
      [left, rect.bottom + CLEAR_PX],
      [left, rect.top - CLEAR_PX - height],
      [rect.right + CLEAR_PX, rect.top],
      [rect.left - CLEAR_PX - width, rect.top],
      [left, maxTop],
      [left, 8],
    ].find(clear) || [left, -9999];
    note.style.top = `${Math.round(y)}px`;
    note.style.left = `${Math.round(x)}px`;
  };
  const showNote = (element, text) => {
    if (!note) {
      note = document.createElement('div');
      note.className = 'ship-guard-note';
      note.setAttribute('role', 'status');
      note.setAttribute('aria-live', 'polite');
      document.body.append(note);
    }

    note.hidden = false;
    note.textContent = text;
    place(element);
    clearTimeout(hideNote);
    hideNote = setTimeout(clearNote, NOTE_MS);
  };

  // Whether a click on a guarded button may go through as far as the browser can tell.
  const allowed = (event, element) => {
    const value = states.get(element);
    return event.isTrusted === true && typeof document.hasFocus === 'function' && document.hasFocus() &&
      !!value && value.since !== null && tabShowing() && now() - value.since >= MIN_VISIBLE_MS;
  };

  // Spared the confirmation: its own button, a form that proves who's there itself, and pages nobody is signed in to
  // (registration's email code, for example), where there's no one to confirm and nothing of theirs to change. Not
  // knowing counts as signed in.
  const signedOut = () => {
    const bar = document.querySelector('[data-ship-framed-bar]');
    return !!bar && !!bar.dataset && bar.dataset.shipSignedIn === 'false';
  };
  const spared = (element) => (element.dataset && (element.dataset.guard === 'stepup' || element.dataset.guardProof !== undefined)) || signedOut();

  // The button the person just confirmed for, while its own repeat of the click is dispatched.
  let confirmedFor = null;
  let confirming = false;

  const stop = (event) => {
    event.preventDefault();
    event.stopImmediatePropagation();
  };

  // Before Blazor (which listens on the document) and before the button itself: the window's capturing phase.
  window.addEventListener('click', (event) => {
    const target = event.target instanceof Element ? event.target.closest('[data-guard]') : null;
    if (!target) {
      return;
    }

    if (confirmedFor === target) {
      return;
    }

    watch();
    if (!allowed(event, target)) {
      stop(event);
      showNote(target, NOTE_TEXT);
      recheck(target);
      return;
    }

    if (tracksVisibility || spared(target)) {
      clearNote();
      return;
    }

    stop(event);
    const frame = window.shipFrame;
    if (confirming) {
      return;
    }

    if (!frame || typeof frame.stepUp !== 'function') {
      showNote(target, NOT_READY_TEXT);
      return;
    }

    confirming = true;
    showNote(target, STEP_UP_TEXT);
    frame.stepUp().then((confirmed) => {
      confirming = false;
      if (confirmed === true) {
        clearNote();
        // Dispatched at once, so the pass can't outlive this one click.
        confirmedFor = target;
        try {
          target.click();
        } finally {
          confirmedFor = null;
        }
      } else {
        showNote(target, confirmed === null ? NOT_READY_TEXT : NOTE_TEXT);
      }
    }, () => {
      confirming = false;
      showNote(target, NOTE_TEXT);
    });
  }, true);

  // The note stays put while the page moves, so a button could slide under it.
  document.addEventListener('scroll', clearNote, true);
  window.addEventListener('resize', clearNote);
  // A password manager's menu, say, or another window may have been in the way: look again when the person comes back.
  window.addEventListener('focus', () => {
    for (const element of document.querySelectorAll('[data-guard]')) {
      recheck(element);
    }
  });
  document.addEventListener('pointerover', (event) => {
    const target = event.target instanceof Element ? event.target.closest('[data-guard]') : null;
    if (target) {
      recheck(target);
    }
  }, true);

  watch();
  if (typeof MutationObserver === 'function') {
    new MutationObserver(watch).observe(root, { subtree: true, childList: true, attributes: true, attributeFilter: ['data-guard'] });
  }
})();
