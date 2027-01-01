// SHIP inside a portal's frame: a guard against clicks a portal could steer (clickjacking) on the buttons that change a
// password, an authenticator, recovery details, an account or Settings, marked data-guard (Dock 1.6 §12.2). Inside a frame, a
// click on one only goes through when:
// - the browser says a person made it (isTrusted) and this page has the focus;
// - the button and the words that say what it does and to whom (its region, below) have been wholly in view for at least half
//   a second, and, with IntersectionObserver v2 (trackVisibility, Chromium), not covered, faded or transformed by anything;
// - for a pointer, the pointer has been over the button for half a second (a touch tap can't show that, a residual risk);
//   for the keyboard, the button has had the focus for half a second.
// Otherwise the click is stopped before Blazor sees it, and "Click again to confirm" appears near the button, clear of every
// guarded one: v2 counts anything drawn over a region, this note included, as covering it.
//
// When a click goes through, the guard tells the live page's server (window.shipFrame.guardPassed), which sends a framed
// sensitive change only with that pass, one per click (FrameGuard). No guarded button is a form's default button (Enter in a
// field does nothing: a disabled submit comes first) or autofocused.
//
// The region is the nearest element marked data-guard-region when it fits in the frame (else the button plus the element in
// it marked data-guard-identity, such as a card's sign-in name line), else the nearest element around the button with words of its
// own (not just other buttons) that fits in the frame; when that's taller than the frame, the button plus the nearest words
// before it. Where the browser doesn't have v2 (Firefox, Safari), "in view" is only on screen with the tab showing, which a
// portal could fake by covering the frame, so there the click also waits for the person to confirm it's them, every time: a
// code from their authenticator app, or their current password (the live page asks, FramedBar). A button whose form already
// proves who's there (data-guard-proof: a current password, a recovery step, a set-password link, registration), pages nobody
// is signed in to, and the confirmation's own button are spared that. Top-level pages load none of this.
(() => {
  const root = document.documentElement;
  if (root.dataset.shipEmbed !== 'framed' || window.top === window.self) {
    return;
  }

  const MIN_VISIBLE_MS = 500;
  const MIN_DWELL_MS = 500;
  // Fully in view, allowing for sub-pixel rounding; observed as a region crosses into and out of that.
  const FULL_RATIO = 0.99;
  const THRESHOLDS = [0, FULL_RATIO, 1];
  // A region may take up to this much of the frame's height, so it can be wholly in view with room to scroll.
  const REGION_SHARE = 0.9;
  // How far up from the button the region is looked for.
  const REGION_DEPTH = 8;
  const NOTE_MS = 6000;
  // How far a revealed region stays from the frame's edges, and how long the scroll that brought it there is its own.
  const EDGE_PX = 16;
  const REVEAL_MS = 300;
  // How far the note stays from any guarded button: more than the furthest a button's shadow or focus ring reaches.
  const CLEAR_PX = 24;
  const NOTE_TEXT = 'Click again to confirm';
  const STEP_UP_TEXT = 'Confirm it\'s you to go on';
  const NOT_READY_TEXT = 'Try again in a moment';
  const CRAMPED_TEXT = 'Not enough room here to show who this is for. Open SHIP in its own window to do this.';
  const states = new WeakMap();
  const regions = new WeakMap();
  // Every region element watched, for placing the note clear of them (ones gone from the page drop out).
  const watchedRegions = new Set();
  const watched = new Set();
  const observedTargets = new Set();
  const now = () => Date.now();
  const tabShowing = () => document.visibilityState !== 'hidden';

  // Whether this browser reports real visibility (IntersectionObserver v2). Without it every guarded click steps up.
  const tracksVisibility = typeof IntersectionObserverEntry === 'function' && !!IntersectionObserverEntry.prototype &&
    'isVisible' in IntersectionObserverEntry.prototype;

  const guardOf = (node) => (node instanceof Element && typeof node.closest === 'function' ? node.closest('[data-guard]') : null);

  // Per observed element: whether the browser last said it's visible (v2) or on screen (v1), and since when, tab showing.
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

  // Words of an element's own: its text without the text of the buttons in it (other buttons' labels say nothing about this one).
  const textOf = (element) => (typeof element.textContent === 'string' ? element.textContent : '').replace(/\s+/g, ' ').trim();
  // A control (Cancel, a link, a field) is something to do, not words that explain: it never counts as them itself.
  const CONTROLS = ['BUTTON', 'A', 'INPUT', 'SELECT', 'TEXTAREA'];
  const isControl = (element) => CONTROLS.includes(String(element.tagName || '').toUpperCase()) ||
    (typeof element.getAttribute === 'function' && element.getAttribute('role') === 'button');
  const ownWords = (element) => {
    if (isControl(element)) {
      return false;
    }

    // Its text without that of every action inside it (buttons, links, fields, menu items): a row of only actions, like
    // "Edit  Reset password  Groups", explains nothing.
    let rest = textOf(element);
    const actions = typeof element.querySelectorAll === 'function'
      ? element.querySelectorAll('button, a, input, select, textarea, [role="button"], [role="link"], [role="menuitem"]')
      : [];
    for (const action of actions) {
      const words = textOf(action);
      const at = words ? rest.indexOf(words) : -1;
      if (at >= 0) {
        rest = rest.slice(0, at) + ' ' + rest.slice(at + words.length);
      }
    }

    return rest.replace(/\s+/g, ' ').trim().length >= 3;
  };
  const hasBox = (element) => {
    if (typeof element.getBoundingClientRect !== 'function') {
      return false;
    }

    const rect = element.getBoundingClientRect();
    return rect.width > 0 && rect.height > 0;
  };
  const fits = (element) => {
    if (typeof element.getBoundingClientRect !== 'function') {
      return false;
    }

    const rect = element.getBoundingClientRect();
    return rect.height <= window.innerHeight * REGION_SHARE && rect.width <= window.innerWidth;
  };
  // Whether the element and the button fit in the frame together.
  const fitsWith = (element, button) => {
    if (!hasBox(element) || typeof button.getBoundingClientRect !== 'function') {
      return false;
    }

    const a = element.getBoundingClientRect();
    const b = button.getBoundingClientRect();
    return Math.max(a.bottom, b.bottom) - Math.min(a.top, b.top) <= window.innerHeight * REGION_SHARE &&
      Math.max(a.right, b.right) - Math.min(a.left, b.left) <= window.innerWidth;
  };
  // In words before the button that are too much to watch with it (a whole stack of questions above the Save), the last part
  // that still fits with it: the nearest words, like the last question and its hint.
  const fittingWords = (element, button, depth = 0) => {
    if (!ownWords(element)) {
      return null;
    }

    if (fitsWith(element, button)) {
      return element;
    }

    const children = element.children ? [...element.children] : [];
    for (let index = children.length - 1; index >= 0 && depth < REGION_DEPTH; index--) {
      const found = fittingWords(children[index], button, depth + 1);
      if (found) {
        return found;
      }
    }

    return null;
  };
  // The nearest words before the button in the page that fit in the frame with it: a heading, a label, a sentence.
  const wordsBefore = (button) => {
    for (let node = button; node && node !== document.body; node = node.parentElement) {
      for (let sibling = node.previousElementSibling; sibling; sibling = sibling.previousElementSibling) {
        const found = fittingWords(sibling, button);
        if (found) {
          return found;
        }
      }
    }

    return null;
  };
  // Buttons whose region names who they act on, in a frame too small to show that with them.
  const cramped = new Set();
  // What must be in view for a guarded button: its region (see the top), as one or two elements.
  const regionOf = (button) => {
    const marked = typeof button.closest === 'function' ? button.closest('[data-guard-region]') : null;
    if (marked && marked !== button) {
      if (fits(marked)) {
        // Room for it now (the frame grew): no longer held. The card is a new target, so its half second starts now.
        cramped.delete(button);
        return [marked];
      }

      // Taller than the frame: the button with the line the region names as saying who or what it acts on.
      const identity = typeof marked.querySelector === 'function' ? marked.querySelector('[data-guard-identity]') : null;
      if (identity) {
        if (fitsWith(identity, button)) {
          cramped.delete(button);
          return [button, identity];
        }

        // Not even the button and who it's for fit: never some other words instead. Held, pointing to SHIP's own window.
        cramped.add(button);
        return [button];
      }
    }

    cramped.delete(button);

    let node = button.parentElement;
    for (let depth = 0; node && node !== document.body && depth < REGION_DEPTH; depth++, node = node.parentElement) {
      // A wrapper with no box of its own (display: contents, like a dialog's focus trap) is never reported in view: look past it.
      if (ownWords(node) && hasBox(node)) {
        if (fits(node)) {
          return [node];
        }

        break;
      }
    }

    const words = wordsBefore(button);
    return words ? [button, words] : [button];
  };

  let observer = null;
  if (typeof IntersectionObserver === 'function') {
    const seen = (entries) => {
      for (const entry of entries) {
        const value = state(entry.target);
        // v2 says whether anything covers, fades or transforms it; v1 only whether it's on screen. Either way the whole region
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

  const observe = (target) => {
    if (observedTargets.has(target)) {
      return;
    }

    observedTargets.add(target);
    if (observer) {
      observer.observe(target);
    } else {
      // Nothing can say whether it's on screen: from when it appeared, with the tab showing.
      const value = state(target);
      value.shown = true;
      settle(value);
    }
  };
  // The button's region, looked for again when the page has changed around it; a new region starts its half second over.
  // The button itself is always watched too: one just rendered into a card already in view needs its own half second
  // (a touch included), so a portal can't slip a new button under a waiting finger.
  const targetsOf = (button) => {
    const region = regionOf(button);
    const fresh = region.includes(button) ? region : [button, ...region];
    const known = regions.get(button);
    if (!known || known.length !== fresh.length || known.some((target, index) => target !== fresh[index])) {
      regions.set(button, fresh);
      fresh.forEach((target) => watchedRegions.add(target));
      fresh.forEach(observe);
      return fresh;
    }

    return known;
  };

  let note = null;
  let hideNote = null;
  const clearNote = () => {
    if (note) {
      note.hidden = true;
      note.textContent = '';
    }

    clearTimeout(hideNote);
  };
  // Scrolls a held button's region wholly into view (the words first, then the button), so the next click can go through:
  // with the top of a long form scrolled away, the button alone in sight would otherwise never count. It stops a little
  // short of the frame's edges, where Chrome counts a region touching the edge as covered. The half second starts once the
  // browser reports it in view; the note this click shows stays up through that scroll.
  let revealedAt = null;
  const reveal = (button) => {
    const targets = regions.get(button) || [];
    if (targets.every((target) => state(target).shown)) {
      return;
    }

    for (const target of targets) {
      if (typeof target.scrollIntoView === 'function') {
        target.scrollIntoView({ block: 'nearest', inline: 'nearest', behavior: 'instant' });
      }
    }

    const boxes = targets.map(boxOf).filter((box) => box && box.height > 0);
    if (boxes.length > 0 && typeof window.scrollBy === 'function') {
      const top = Math.min(...boxes.map((box) => box.top));
      const bottom = Math.max(...boxes.map((box) => box.bottom));
      const room = window.innerHeight - EDGE_PX;
      if (top < EDGE_PX && bottom + (EDGE_PX - top) <= room) {
        window.scrollBy({ top: top - EDGE_PX, behavior: 'instant' });
      } else if (bottom > room && top - (bottom - room) >= EDGE_PX) {
        window.scrollBy({ top: bottom - room, behavior: 'instant' });
      }
    }

    revealedAt = now();
  };
  // Asks the browser for a fresh reading of a region that isn't counted as visible, so one that's in plain sight again never
  // stays refused for want of an update. Only the browser's answer counts, and the half second starts over with it.
  const recheck = (button) => {
    if (!observer || typeof observer.unobserve !== 'function' || !regions.has(button)) {
      return;
    }

    for (const target of regions.get(button)) {
      if (state(target).since === null) {
        observer.unobserve(target);
        observer.observe(target);
      }
    }
  };

  // A disabled submit button before every form a guarded submit button belongs to, so the guarded one is never the form's
  // default button and Enter in one of its fields submits nothing. It sits at the top of the page, outside what Blazor draws,
  // tied to the form by its id.
  let formIds = 0;
  const noDefault = (button) => {
    const form = button.form;
    if (!form || button.type !== 'submit' || typeof document.createElement !== 'function') {
      return;
    }

    if (!form.id) {
      formIds += 1;
      form.id = `ship-guarded-form-${formIds}`;
    }

    if (document.querySelector(`button[data-ship-no-default="${form.id}"]`)) {
      return;
    }

    const blocker = document.createElement('button');
    blocker.type = 'submit';
    blocker.disabled = true;
    blocker.hidden = true;
    blocker.tabIndex = -1;
    blocker.setAttribute('form', form.id);
    blocker.setAttribute('aria-hidden', 'true');
    blocker.setAttribute('data-ship-no-default', form.id);
    document.body.prepend(blocker);
  };

  // Buttons appear and go as Blazor renders; each is watched from when it's first seen.
  // Buttons and regions gone from the page: no longer watched, and their time in view forgotten, so one put back later
  // starts over and nothing holds on to old elements.
  const prune = () => {
    const gone = (element) => element.isConnected === false;
    for (const element of [...watched].filter(gone)) {
      watched.delete(element);
      regions.delete(element);
      cramped.delete(element);
    }

    for (const target of [...observedTargets].filter(gone)) {
      if (observer) {
        observer.unobserve(target);
      }

      observedTargets.delete(target);
      watchedRegions.delete(target);
      states.delete(target);
    }
  };
  const watch = () => {
    prune();
    for (const element of document.querySelectorAll('[data-guard]')) {
      if (watched.has(element)) {
        continue;
      }

      watched.add(element);
      // It may have appeared under the note.
      clearNote();
      // Never autofocused: the half second of focus must come from the person.
      if (element.autofocus) {
        element.autofocus = false;
      }

      if (document.activeElement === element && typeof element.blur === 'function') {
        element.blur();
      }

      noDefault(element);
      targetsOf(element);
    }
  };

  document.addEventListener('visibilitychange', () => {
    for (const element of document.querySelectorAll('[data-guard]')) {
      for (const target of regions.get(element) || []) {
        settle(state(target));
      }
    }
  });

  // How long the pointer has been over a guarded button, and the focus on one.
  let hovered = null;
  let hoveredSince = null;
  let focused = null;
  let focusedSince = null;
  document.addEventListener('pointerover', (event) => {
    const target = guardOf(event.target);
    if (target !== hovered) {
      hovered = target;
      hoveredSince = target ? now() : null;
    }

    if (target) {
      recheck(target);
    }
  }, true);
  document.addEventListener('pointerout', (event) => {
    if (hovered && guardOf(event.relatedTarget) !== hovered) {
      hovered = null;
      hoveredSince = null;
    }
  }, true);
  document.addEventListener('focusin', (event) => {
    const target = guardOf(event.target);
    if (target !== focused) {
      focused = target;
      focusedSince = target ? now() : null;
    }
  }, true);
  document.addEventListener('focusout', (event) => {
    if (focused && guardOf(event.relatedTarget) !== focused) {
      focused = null;
      focusedSince = null;
    }
  }, true);

  // Below the button's region, or above or beside it, or else at the bottom or top of the frame: wherever it's clear of
  // every guarded button and every region watched (over one, the browser would count that region as covered and hold the
  // next click too). With nowhere clear it goes out of sight, where screen readers still announce it.
  const boxOf = (element) => (typeof element.getBoundingClientRect === 'function' ? element.getBoundingClientRect() : null);
  const place = (element) => {
    const own = [element, ...(regions.get(element) || [])].map(boxOf).filter((box) => box && box.width > 0 && box.height > 0);
    if (own.length === 0) {
      return;
    }

    note.style.top = '0px';
    note.style.left = '0px';
    const rect = {
      left: Math.min(...own.map((box) => box.left)), top: Math.min(...own.map((box) => box.top)),
      right: Math.max(...own.map((box) => box.right)), bottom: Math.max(...own.map((box) => box.bottom)),
    };
    const { width, height } = note.getBoundingClientRect();
    const maxLeft = window.innerWidth - width - 8;
    const maxTop = window.innerHeight - height - 8;
    const left = Math.max(8, Math.min(boxOf(element) ? boxOf(element).left : rect.left, maxLeft));
    for (const target of watchedRegions) {
      if (target.isConnected === false) {
        watchedRegions.delete(target);
      }
    }

    const watched = [...watchedRegions];
    const guarded = [...document.querySelectorAll('[data-guard]'), ...watched].map(boxOf)
      .filter((other) => other && other.width > 0 && other.height > 0);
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

  // A click from the keyboard (Enter or Space on a focused button) carries no pointer; a touch tap can't hover.
  const fromKeyboard = (event) => event.detail === 0 && !event.pointerType;
  const dwelled = (event, element) => {
    const at = now();
    if (fromKeyboard(event)) {
      return focused === element && focusedSince !== null && at - focusedSince >= MIN_DWELL_MS;
    }

    return event.pointerType === 'touch' || (hovered === element && hoveredSince !== null && at - hoveredSince >= MIN_DWELL_MS);
  };

  // Whether a click on a guarded button may go through as far as the browser can tell.
  const allowed = (event, element) => {
    if (event.isTrusted !== true || typeof document.hasFocus !== 'function' || !document.hasFocus() || !tabShowing()) {
      return false;
    }

    const targets = targetsOf(element);
    if (cramped.has(element)) {
      return false;
    }

    return targets.every((target) => {
      const value = states.get(target);
      return !!value && value.since !== null && now() - value.since >= MIN_VISIBLE_MS;
    }) && dwelled(event, element);
  };

  // Spared the confirmation: its own button, a form that proves who's there itself, and pages nobody is signed in to
  // (registration's email code, for example), where there's no one to confirm and nothing of theirs to change. Not
  // knowing counts as signed in.
  const signedOut = () => {
    const bar = document.querySelector('[data-ship-framed-bar]');
    return !!bar && !!bar.dataset && bar.dataset.shipSignedIn === 'false';
  };
  const spared = (element) => (element.dataset && (element.dataset.guard === 'stepup' || element.dataset.guardProof !== undefined)) || signedOut();

  // A form that proves who's there itself, posted as plain HTML to its own endpoint (/signin/setup, /secure-account): those
  // pages have no circuit to tell, and the endpoint checks what the form carries (the code typed, the emailed token, the
  // antiforgery token), so the guard's own checks are all it needs here.
  const postsItself = (element) => {
    const form = element.form;
    return !!element.dataset && element.dataset.guardProof !== undefined && !!form && typeof form.getAttribute === 'function' &&
      String(form.getAttribute('method') || '').toLowerCase() === 'post' && !!form.getAttribute('action');
  };

  // Tells the server this click passed, before Blazor sees it. False when there's no live page to tell yet.
  const pass = (visible, isSpared) => {
    const frame = window.shipFrame;
    return !!frame && typeof frame.guardPassed === 'function' && frame.guardPassed(visible, isSpared) === true;
  };

  // The button the person just confirmed for, while its own repeat of the click is dispatched.
  let confirmedFor = null;
  let confirming = false;

  const stop = (event) => {
    event.preventDefault();
    event.stopImmediatePropagation();
  };

  // Before Blazor (which listens on the document) and before the button itself: the window's capturing phase.
  window.addEventListener('click', (event) => {
    const target = guardOf(event.target);
    if (!target) {
      return;
    }

    if (confirmedFor === target) {
      return;
    }

    watch();
    if (!allowed(event, target)) {
      stop(event);
      reveal(target);
      showNote(target, cramped.has(target) ? CRAMPED_TEXT : NOTE_TEXT);
      recheck(target);
      return;
    }

    if (postsItself(target)) {
      clearNote();
      return;
    }

    if (tracksVisibility || spared(target)) {
      if (!pass(tracksVisibility, spared(target))) {
        stop(event);
        showNote(target, NOT_READY_TEXT);
        return;
      }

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
      if (confirmed === true && pass(false, false)) {
        clearNote();
        // Dispatched at once, so the pass can't outlive this one click.
        confirmedFor = target;
        try {
          target.click();
        } finally {
          confirmedFor = null;
        }
      } else {
        showNote(target, confirmed === null || confirmed === true ? NOT_READY_TEXT : NOTE_TEXT);
      }
    }, () => {
      confirming = false;
      showNote(target, NOTE_TEXT);
    });
  }, true);

  // The note stays put while the page moves, so a button could slide under it.
  document.addEventListener('scroll', () => {
    if (revealedAt === null || now() - revealedAt >= REVEAL_MS) {
      clearNote();
    }
  }, true);
  // The frame grew or shrank (the host acting on dock:resize, say): what must be in view is measured again now, not at the
  // next click, so a card that fits at last is ready half a second after it's seen, with no click held for the change.
  window.addEventListener('resize', () => {
    clearNote();
    prune();
    for (const element of watched) {
      targetsOf(element);
    }
  });
  // A password manager's menu, say, or another window may have been in the way: look again when the person comes back.
  window.addEventListener('focus', () => {
    for (const element of document.querySelectorAll('[data-guard]')) {
      recheck(element);
    }
  });

  watch();
  if (typeof MutationObserver === 'function') {
    new MutationObserver(watch).observe(root, { subtree: true, childList: true, attributes: true, attributeFilter: ['data-guard'] });
  }
})();
