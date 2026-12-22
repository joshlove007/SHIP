// SHIP inside a portal's frame: a guard against clicks a portal could steer (clickjacking) on the buttons that change a
// password, an authenticator, recovery details, an account or Settings, marked data-guard. Inside a frame, a click on one
// only goes through when the browser says a person made it (isTrusted, from a pointer or the keyboard), this page has the
// focus, and the button has been visible for at least half a second: with IntersectionObserver v2 (trackVisibility), not
// covered or faded by anything, the portal's page included; elsewhere on screen with the tab showing. Otherwise the click
// is stopped before Blazor sees it, once, and "Click again to confirm" appears next to the button. Top-level pages load
// none of this.
(() => {
  const root = document.documentElement;
  if (root.dataset.shipEmbed !== 'framed' || window.top === window.self) {
    return;
  }

  const MIN_VISIBLE_MS = 500;
  const NOTE_MS = 6000;
  const NOTE_TEXT = 'Click again to confirm';
  const states = new WeakMap();
  const watched = new WeakSet();
  const now = () => Date.now();
  const tabShowing = () => document.visibilityState !== 'hidden';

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
        // v2 says whether anything covers, fades or transforms it; v1 only whether it's on screen.
        value.shown = typeof entry.isVisible === 'boolean' ? entry.isVisible : entry.isIntersecting;
        settle(value);
      }
    };
    try {
      observer = new IntersectionObserver(seen, { trackVisibility: true, delay: 100, threshold: [0, 1] });
    } catch {
      observer = new IntersectionObserver(seen, { threshold: [0, 1] });
    }
  }

  // Buttons appear and go as Blazor renders; each is watched from when it's first seen.
  const watch = () => {
    for (const element of document.querySelectorAll('[data-guard]')) {
      if (watched.has(element)) {
        continue;
      }

      watched.add(element);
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

  let note = null;
  let hideNote = null;
  const clearNote = () => {
    if (note) {
      note.hidden = true;
      note.textContent = '';
    }

    clearTimeout(hideNote);
  };
  const showNote = (element) => {
    if (!note) {
      note = document.createElement('div');
      note.className = 'ship-guard-note';
      note.setAttribute('role', 'status');
      note.setAttribute('aria-live', 'polite');
      document.body.append(note);
    }

    const rect = typeof element.getBoundingClientRect === 'function' ? element.getBoundingClientRect() : null;
    if (rect) {
      note.style.top = `${Math.round(rect.bottom + 6)}px`;
      note.style.left = `${Math.max(8, Math.round(rect.left))}px`;
    }

    note.hidden = false;
    note.textContent = NOTE_TEXT;
    clearTimeout(hideNote);
    hideNote = setTimeout(clearNote, NOTE_MS);
  };

  // Whether a click on a guarded button may go through.
  const allowed = (event, element) => {
    const value = states.get(element);
    return event.isTrusted === true && typeof document.hasFocus === 'function' && document.hasFocus() &&
      !!value && value.since !== null && tabShowing() && now() - value.since >= MIN_VISIBLE_MS;
  };

  // Before Blazor (which listens on the document) and before the button itself: the window's capturing phase.
  window.addEventListener('click', (event) => {
    const target = event.target instanceof Element ? event.target.closest('[data-guard]') : null;
    if (!target) {
      return;
    }

    watch();
    if (allowed(event, target)) {
      clearNote();
      return;
    }

    event.preventDefault();
    event.stopImmediatePropagation();
    showNote(target);
  }, true);

  watch();
  if (typeof MutationObserver === 'function') {
    new MutationObserver(watch).observe(root, { subtree: true, childList: true, attributes: true, attributeFilter: ['data-guard'] });
  }
})();
