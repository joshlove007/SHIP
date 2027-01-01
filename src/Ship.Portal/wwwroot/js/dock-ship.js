// SHIP's side of the Dock protocol, wire version 1 (OwnWaters-Dock protocol.md): the handshake, and the messages SHIP sends and
// accepts. Names come from dock-protocol.js, the checks on who may send what and how much from dock-transport.js, and
// what SHIP does with a message (navigation, theme, search as the signed-in user) from frame.js.
(() => {
  const dock = window.shipDockProtocol;
  const transport = window.shipDockTransport;
  const frame = window.shipFrame;
  if (!dock || !transport || !frame || !frame.framed || window.top === window.self) {
    return;
  }

  const T = dock.types;
  const C = dock.capabilities;
  const root = document.documentElement;
  // A surface page (Dock 1.1 §8.3): its own handshake, then only dock:resize, dock:open and dock:context.
  const surface = transport.isToken(root.dataset.shipSurface) ? root.dataset.shipSurface : null;
  const parse = (text, fallback) => {
    try {
      const value = JSON.parse(text);
      return value === null || value === undefined ? fallback : value;
    } catch {
      return fallback;
    }
  };

  // The paired hosts and what SHIP approved for each; the app's id, name and version for hello.
  const hosts = parse(root.dataset.shipDockHosts, [])
    .filter((host) => host && typeof host.origin === 'string' && host.origin !== 'null' && Array.isArray(host.capabilities))
    .map((host) => ({
      origin: host.origin,
      capabilities: host.capabilities.filter((token) => Object.values(C).includes(token)).slice(0, dock.limits.capabilities),
      fullApp: host.fullApp === true,
    }));
  if (hosts.length === 0) {
    return;
  }

  const appInfo = parse(root.dataset.shipApp, {});
  const app = { id: transport.isToken(appInfo.id) ? appInfo.id : 'app', name: transport.cleanText(appInfo.name, dock.limits.name) || 'SHIP' };
  if (typeof appInfo.version === 'string' && /^[0-9A-Za-z.+-]{1,32}$/.test(appInfo.version)) {
    app.version = appInfo.version;
  }

  let host = null;
  // The welcome's subject (A18): the objectGUID of the person signed in to the host, a hint only. Null without one.
  let subject = null;
  const granted = new Set();
  const sent = {};
  const navigations = transport.limiter(...dock.rates.navigate);
  const searches = transport.limiter(...dock.rates.search);
  let searching = false;
  const outLimits = {
    [T.location]: transport.limiter(...dock.rates.location),
    [T.badge]: transport.limiter(...dock.rates.badge),
    [T.shortcut]: transport.limiter(...dock.rates.shortcut),
    [T.resize]: transport.limiter(...dock.rates.resize),
    [T.open]: transport.limiter(...dock.rates.open),
    [T.changed]: transport.limiter(...dock.rates.changed),
  };
  const trailing = {};

  const envelope = (type, fields) => ({ [dock.field]: link.version() || dock.versions[dock.versions.length - 1], type, ...fields });

  // A granted message, within its own rate. A state update that couldn't go out (over its own rate, or over the shared one
  // that many hellos can use up) is tried again shortly, with whatever is latest then.
  const send = (type, fields, retry) => {
    if (!host || !granted.has(dock.capabilityOf[type])) {
      return false;
    }

    const limit = outLimits[type];
    if ((limit && !limit()) || !link.send(envelope(type, fields))) {
      if (retry) {
        clearTimeout(trailing[type]);
        trailing[type] = setTimeout(retry, 250);
      }

      return false;
    }

    return true;
  };

  // dock:changed (§8.2, since 1.5): the latest save not yet sent. Over the rate, or before the welcome, it waits and goes
  // later; a newer save replaces it, as the host's one read covers both.
  let unsent = null;
  const sendChanged = () => {
    if (unsent && send(T.changed, unsent, sendChanged)) {
      unsent = null;
    }
  };

  // Docked for someone else: the host's person isn't the one signed in here (both known).
  const otherPerson = (page) => subject !== null && page.signedIn && page.person !== null && page.person !== subject;
  // The host named the very person signed in here, so its own "signed in as" covers SHIP's too.
  const samePerson = (page) => subject !== null && page.signedIn && page.person === subject;

  // Sends what changed (everything right after welcome): the address and title, the sections, the badge.
  const publish = (page, force) => {
    if (!host) {
      return;
    }

    const changed = (key, payload) => {
      const value = JSON.stringify(payload);
      if (!force && sent[key] === value) {
        return false;
      }

      sent[key] = value;
      return true;
    };
    const again = () => publish(frame.page(), false);
    // Docked for someone else, SHIP shows that account nothing: no sections, no badge, as if signed out.
    const other = otherPerson(page);
    frame.setOtherPerson(other, samePerson(page));
    const signedIn = page.signedIn && !other;

    const path = transport.checkPath(page.path);
    if (path) {
      const location = { path };
      const title = transport.cleanText(page.title, dock.limits.title);
      if (title) {
        location.title = title;
      }

      if (changed('location', location) && !send(T.location, location, again)) {
        sent.location = null;
      }
    }

    // Live and rights-filtered; console sections only for a host allowed the console; none when signed out.
    const console = frame.consoleOrigins.includes(host.origin);
    const items = signedIn
      ? page.sections
        .filter((section) => section && transport.isToken(section.id) && transport.checkPath(section.path) && (console || section.console !== true))
        .map((section) => ({ id: section.id, label: transport.cleanText(section.label, dock.limits.label), path: transport.checkPath(section.path) }))
        .filter((section) => section.label)
        .slice(0, dock.limits.sections)
      : [];
    const current = items.some((section) => section.id === page.current) ? page.current : null;
    const sections = { items, current };
    if (changed('sections', sections) && !send(T.sections, sections, again)) {
      sent.sections = null;
    }

    const badge = signedIn && page.badge && dock.tones.includes(page.badge.tone) && transport.cleanText(page.badge.label, dock.limits.badgeLabel)
      ? {
          tone: page.badge.tone,
          label: transport.cleanText(page.badge.label, dock.limits.badgeLabel),
          ...(transport.isToken(page.badge.reason) ? { reason: page.badge.reason } : {}),
        }
      : null;
    if ((badge !== null || sent.badge !== undefined) && changed('badge', { badge }) && !send(T.badge, { badge }, again)) {
      sent.badge = null;
    }
  };

  // Exactly one dock:results per accepted search, within the manifest's 500 ms (pages only if the directory is late).
  const SEARCH_REPLY_MS = 450;
  const search = (data) => {
    if (!transport.isRequestId(data.requestId) || typeof data.query !== 'string' || data.query.length > dock.limits.query ||
        searching || !searches()) {
      return;
    }

    if (otherPerson(frame.page())) {
      send(T.results, { requestId: data.requestId, items: [] });
      return;
    }

    searching = true;
    const requestId = data.requestId;
    let replied = false;
    const reply = (items) => {
      if (replied) {
        return;
      }

      replied = true;
      searching = false;
      const results = (Array.isArray(items) ? items : [])
        .map((item) => item && ({
          kind: transport.isToken(item.kind) && item.kind !== 'action' ? item.kind : null,
          label: transport.cleanText(item.label, dock.limits.label),
          detail: transport.cleanText(item.detail, dock.limits.detail),
          path: transport.checkPath(item.path),
        }))
        .filter((item) => item && item.kind && item.label && item.path && !frame.refusesNavigation(item.path, host && host.origin))
        .slice(0, dock.limits.results)
        .map((item) => (item.detail ? item : { kind: item.kind, label: item.label, path: item.path }));
      send(T.results, { requestId, items: results });
    };
    setTimeout(() => reply([]), SEARCH_REPLY_MS);
    frame.search(data.query, host.origin).then(reply, () => reply([]));
  };

  const receive = (data, origin) => {
    if (data.type === T.welcome) {
      welcome(data, origin);
      return;
    }

    if (!host || !granted.has(dock.capabilityOf[data.type])) {
      return;
    }

    switch (data.type) {
      case T.theme:
        if (dock.themes.includes(data.mode)) {
          frame.applyTheme(data.mode, data.accent);
        }

        break;
      case T.navigate:
        if (typeof data.path === 'string' && navigations()) {
          frame.navigate(data.path, host.origin);
        }

        break;
      case T.search:
        search(data);
        break;
      case T.context:
        context(data);
        break;
      default:
        break;
    }
  };

  // §6, §8.1: { kind: 'user', id: <objectGUID> } (other fields ignored, §6), or no subject at all.
  const subjectOf = (value) => {
    if (!value || typeof value !== 'object' || Array.isArray(value) ||
        value.kind !== dock.subjectUser || typeof value.id !== 'string' || !dock.objectGuid.test(value.id)) {
      return null;
    }

    return value.id;
  };

  // §7: record the version and the grants (only what SHIP approved for this host), apply the theme, hide the slim row when
  // the host shows the sections, then send the location and the sections.
  const welcome = (data, origin) => {
    if (host || !Number.isInteger(data.version) || !dock.versions.includes(data.version) || !Array.isArray(data.granted) ||
        data.granted.length > dock.limits.capabilities || !data.granted.every((token) => typeof token === 'string') ||
        (data.host !== undefined && (typeof data.host !== 'object' || data.host === null)) ||
        (data.theme !== undefined && (typeof data.theme !== 'object' || data.theme === null))) {
      return;
    }

    const approved = hosts.find((candidate) => candidate.origin === origin);
    if (!approved || (surface && (!approved.capabilities.includes(C.surfaces) || !data.granted.includes(C.surfaces))) ||
        !link.pin(origin, data.version)) {
      return;
    }

    host = { origin, name: transport.cleanText(data.host && data.host.name, dock.limits.name) || '' };
    data.granted.filter((token) => approved.capabilities.includes(token)).forEach((token) => granted.add(token));
    clearTimeout(noWelcome);
    if (granted.has(C.theme) && data.theme && dock.themes.includes(data.theme.mode)) {
      frame.applyTheme(data.theme.mode, data.theme.accent);
    }

    // welcome.host.tab (Dock §9.1): passed on as it came, at most 256 characters, from surfaces too; the server checks it,
    // takes it only for the host it checked and from an admin, and only ever joins it onto this host's origin.
    const tab = data.host && typeof data.host.tab === 'string' && data.host.tab.length <= 256 ? data.host.tab : null;
    subject = subjectOf(data.subject);
    if (surface) {
      // A surface for someone else shows that account nothing either (A18).
      frame.setOtherPerson(otherPerson(frame.page()));
      frame.setHost(origin, false, tab);
      resize();
      sendChanged();
      return;
    }

    frame.setHost(origin, granted.has(C.sections), tab);
    publish(frame.page(), true);
    sendChanged();
  };

  // dock:context (§8.1): for this surface only; a subject must be { kind: 'user', id: <lower-case objectGUID> } ('group' for
  // admin.group), a subject of the wrong type drops the message, and one of a kind the surface doesn't take counts as none. A hint: the live page reads it
  // with the signed-in person's rights.
  const contexts = transport.limiter(...dock.rates.navigate);
  let lastContext;
  const context = (data) => {
    if (!surface || data.surface !== surface) {
      return;
    }

    const subject = data.subject;
    if (subject !== undefined && (typeof subject !== 'object' || subject === null || Array.isArray(subject) ||
        typeof subject.kind !== 'string' || typeof subject.id !== 'string')) {
      return;
    }

    const kind = surface === dock.groupSurface ? dock.subjectGroup : dock.subjectUser;
    const id = subject && subject.kind === kind && dock.objectGuid.test(subject.id) ? subject.id : null;
    // The same subject again changes nothing; a new one at most 4 times a second (each is a directory read).
    if (id === lastContext || !contexts()) {
      return;
    }

    lastContext = id;
    frame.surfaceContext(id);
  };

  // dock:resize (§8.3): the content's height in whole CSS pixels, when it changes, at most 10 a second (the latest one goes
  // out once the rate allows). Dialogs and menus count, so they fit in the frame. A sign-in started in the frame asks for
  // room first (TALL); its own pages keep that minimum and report their height when they change.
  const TALL = 640;
  let lastHeight = null;
  // The most asked for while a dialog is open, so it never shrinks back into clipping it.
  let dialogFloor = 0;
  let tall = root.dataset.shipSurfaceSignin === '1';
  let pendingTall = null;
  const heightOf = (element) => (element && typeof element.getBoundingClientRect === 'function' ? element.getBoundingClientRect().height : 0);
  // How much of a dialog is out of view inside its own scrolling parts (its content, or the dialog itself).
  const overflowOf = (dialog) => {
    let hidden = 0;
    const parts = [dialog].concat(typeof dialog.querySelectorAll === 'function' ? Array.prototype.slice.call(dialog.querySelectorAll('.mud-dialog-content')) : []);
    parts.forEach((part) => {
      if (part && typeof part.scrollHeight === 'number' && typeof part.clientHeight === 'number') {
        hidden = Math.max(hidden, part.scrollHeight - part.clientHeight);
      }
    });
    return Math.max(0, hidden);
  };
  // Once a dialog has its room (nothing of it hidden), the field it asks for is put in view and gets the cursor, unless a
  // control in it has it already. Checked on each resize and layout change, so it runs on the one that clears the clipping,
  // however long the host takes; a host that never gives the room still gets it after REVEAL_ANYWAY.
  const REVEAL_ANYWAY = 1000;
  const shown = typeof WeakSet === 'function' ? new WeakSet() : null;
  const waiting = typeof WeakSet === 'function' ? new WeakSet() : null;
  const reveal = (dialog) => {
    if (shown.has(dialog)) {
      return;
    }

    // Only the dialog on top, and one still on the page: one under another ("Confirm it's you" over Reset password) waits,
    // not marked, so it's revealed once it's on top again.
    const open = typeof document.querySelectorAll === 'function' ? document.querySelectorAll('.mud-dialog') : [];
    if (dialog.isConnected === false || open.length === 0 || open[open.length - 1] !== dialog) {
      waiting.delete(dialog);
      return;
    }

    shown.add(dialog);
    const field = typeof dialog.querySelector === 'function'
      ? dialog.querySelector('input:not([disabled]):not([type="hidden"]), textarea:not([disabled]), select:not([disabled])')
      : null;
    if (!field) {
      return;
    }

    // The dialog itself holding focus (MudBlazor's focus trap) doesn't count; a control in it does, and then the person is
    // already somewhere in the dialog: neither the cursor nor the view moves.
    const active = document.activeElement;
    const inControl = active && typeof active.matches === 'function' && active.matches('input, textarea, select, button, [contenteditable="true"]') &&
      typeof dialog.contains === 'function' && dialog.contains(active);
    if (inControl) {
      return;
    }

    if (typeof field.focus === 'function') {
      field.focus({ preventScroll: true });
    }

    if (typeof field.scrollIntoView === 'function') {
      field.scrollIntoView({ block: 'nearest' });
    }
  };
  const revealDialogs = () => {
    if (!shown || typeof document.querySelectorAll !== 'function') {
      return;
    }

    Array.prototype.forEach.call(document.querySelectorAll('.mud-dialog'), (dialog) => {
      if (shown.has(dialog)) {
        return;
      }

      if (overflowOf(dialog) === 0) {
        reveal(dialog);
      } else if (!waiting.has(dialog)) {
        waiting.add(dialog);
        setTimeout(() => reveal(dialog), REVEAL_ANYWAY);
      }
    });
  };
  const contentHeight = () => {
    let height = heightOf(document.querySelector('[data-ship-surface-content]'));
    const all = (selector) => (typeof document.querySelectorAll === 'function' ? document.querySelectorAll(selector) : []);
    // A dialog fits with a margin; one that already fills the frame (narrow frames make them full-screen) keeps the frame as
    // it is, so its own height never feeds back into a bigger one.
    const viewport = typeof window.innerHeight === 'number' ? window.innerHeight : 0;
    // A dialog held in by the frame scrolls inside itself, so what it's missing is added (SH-29): that part shrinks as the
    // frame grows, so this settles at the dialog's full height.
    // The host's frame and the dialog's own margins may take more than the 32 px allowed for, so while part of a dialog is
    // still hidden the ask is at least the frame's real height now plus that part (never the last ask, which the host may
    // not have applied yet: measuring the same layout twice asks the same); once nothing is hidden it doesn't shrink back
    // while a dialog stays open.
    const dialogs = all('.mud-dialog');
    Array.prototype.forEach.call(dialogs, (dialog) => {
      const own = heightOf(dialog);
      const hidden = overflowOf(dialog);
      const fits = own >= viewport - 1 ? viewport : own + 32;
      height = Math.max(height, hidden > 0 ? Math.max(fits, viewport) + hidden : fits);
    });
    dialogFloor = dialogs.length > 0 ? Math.max(dialogFloor, height) : 0;
    height = Math.max(height, dialogFloor);
    // A menu fits down to its bottom edge, wherever it opens.
    Array.prototype.forEach.call(all('.mud-popover-open'), (popover) => {
      if (popover && typeof popover.getBoundingClientRect === 'function') {
        height = Math.max(height, popover.getBoundingClientRect().bottom + (window.scrollY || 0) + 8);
      }
    });
    if (tall) {
      height = Math.max(height, TALL);
    }

    return Math.min(dock.limits.resizeHeight, Math.max(0, Math.ceil(height)));
  };
  // The height the card's content needs without its reserved minimum (SH-16), kept once the real view is up (a marked view,
  // nothing loading, no dialog), for the next first paint. A number per surface, nothing about anyone.
  let keptHeight = null;
  const keepHeight = () => {
    const main = document.querySelector('[data-ship-surface-content]');
    if (!main || !document.querySelector('[data-ship-surface-ready]') || document.querySelector('.mud-dialog, .mud-skeleton, [aria-busy="true"]') ||
        root.dataset.shipOtherPerson !== undefined || typeof main.getBoundingClientRect !== 'function' || typeof getComputedStyle !== 'function') {
      return;
    }

    const top = main.getBoundingClientRect().top;
    let bottom = top;
    Array.prototype.forEach.call(main.children, (child) => {
      const box = child.getBoundingClientRect();
      if (box.height > 0) {
        bottom = Math.max(bottom, box.bottom + (Number.parseFloat(getComputedStyle(child).marginBottom) || 0));
      }
    });
    const needed = Math.ceil(bottom - top + (Number.parseFloat(getComputedStyle(main).paddingBottom) || 0));
    const limits = dock.surfaceHeight;
    if (needed < limits.min || needed > limits.max || needed === keptHeight) {
      return;
    }

    keptHeight = needed;
    try {
      window.localStorage.setItem(limits.key + surface, String(needed));
    } catch {
      // No storage in this frame: the stylesheet's first guess is used next time.
    }
  };

  const resize = () => {
    if (!surface || !host || !granted.has(C.surfaces)) {
      return false;
    }

    keepHeight();
    const height = contentHeight();
    if (height === lastHeight) {
      revealDialogs();
      return true;
    }

    if (send(T.resize, { height }, resize)) {
      lastHeight = height;
      revealDialogs();
      if (tall && height >= TALL && pendingTall) {
        const anchor = pendingTall;
        pendingTall = null;
        if (typeof anchor.click === 'function') {
          anchor.click();
        } else {
          const path = frame.localPath(anchor.getAttribute('href'));
          if (path) {
            location.assign(path);
          }
        }
      }
      return true;
    }

    return false;
  };

  if (surface) {
    let pending = null;
    const soon = () => {
      if (pending === null) {
        pending = setTimeout(() => {
          pending = null;
          resize();
        }, 50);
      }
    };
    // The body, never the content element: the live page replaces the prerendered one.
    if (typeof ResizeObserver === 'function' && document.body) {
      new ResizeObserver(soon).observe(document.body);
    }

    window.addEventListener('resize', soon);

    if (typeof MutationObserver === 'function' && document.body) {
      new MutationObserver(soon).observe(document.body, { subtree: true, childList: true, attributes: true, attributeFilter: ['class', 'style'] });
    }

    // Links (§2.8): SHIP's pages go to its docked tab through dock:open; the pages a host may never send the frame to open
    // at the top level, as from the docked tab. Popups, new tabs and the frame's own sign-in are left alone.
    document.addEventListener('click', (event) => {
      if (root.dataset.shipSurfaceSignin === '1') {
        return;
      }

      const link = event.target instanceof Element ? event.target.closest('a[href]') : null;
      if (!link || event.defaultPrevented || event.button !== 0 || event.ctrlKey || event.metaKey || event.shiftKey || event.altKey) {
        return;
      }

      if (link.hasAttribute('data-ship-surface-tall')) {
        tall = true;
        lastHeight = null;
        if (host && granted.has(C.surfaces) && !resize()) {
          pendingTall = link;
          event.preventDefault();
          return;
        }
      }

      if (link.hasAttribute('data-ship-popup') || link.hasAttribute('data-ship-surface-stay') || link.hasAttribute('download') ||
          (link.getAttribute('target') || '') === '_blank') {
        return;
      }

      const path = frame.localPath((link.getAttribute('href') || '').split('#')[0]);
      if (!path) {
        return;
      }

      event.preventDefault();
      if (frame.refusesNavigation(path, host && host.origin) || !host || !granted.has(C.surfaces)) {
        window.open(path, '_blank', 'noopener');
        return;
      }

      send(T.open, { path: frame.hostPath(path) });
    }, true);
  }

  const link = transport.open({ origins: hosts.map((candidate) => candidate.origin), parent: window.parent, receive });

  // Ctrl+K (Cmd+K on Apple systems) opens the host's palette instead of SHIP's, when granted. On Apple systems plain Ctrl+K
  // in a text field is the system's own shortcut, so it's left alone entirely.
  const apple = /Mac|iPhone|iPad/.test(navigator.platform || navigator.userAgent || '');
  frame.onShortcut = (event) => {
    if (!host || !granted.has(C.shortcuts)) {
      return false;
    }

    const field = event.target instanceof Element && event.target.closest('input, textarea, [contenteditable=""], [contenteditable="true"]');
    if (apple && event.ctrlKey && !event.metaKey && field) {
      return 'leave';
    }

    send(T.shortcut, { name: dock.shortcutSearch });
    return true;
  };

  // Its own listener, ahead of SHIP's palette (which isn't on every page, the sign-in button page for one): what the host
  // takes, or what's left to the system, never reaches the palette, so one key press is one message at most.
  window.addEventListener('keydown', (event) => {
    if ((event.key !== 'k' && event.key !== 'K') || !(event.ctrlKey || event.metaKey) || event.altKey || event.shiftKey) {
      return;
    }

    const taken = frame.onShortcut(event);
    if (taken === true) {
      event.preventDefault();
    }

    if (taken) {
      event.stopImmediatePropagation();
    }
  }, true);

  if (!surface) {
    frame.watch((page) => publish(page, false));
  }

  // A save the live page reports (frame.js): exactly the kind and the objectGUID, nothing else.
  frame.onChanged = (kind, id) => {
    if ((kind === dock.subjectUser || kind === dock.subjectGroup) && typeof id === 'string' && dock.objectGuid.test(id)) {
      unsent = { kind, id };
      sendChanged();
    }
  };
  frame.takeChanged();

  // §7: hello to each paired host (the browser delivers it only to the real parent), at 0, 500 and 1,000 ms until welcome.
  const hellos = new Map();
  const hello = () => {
    if (host) {
      return;
    }

    hosts.forEach((candidate) => {
      const count = hellos.get(candidate.origin) || 0;
      if (count < dock.rates.helloPerDocument) {
        hellos.set(candidate.origin, count + 1);
        link.send({
          [dock.field]: dock.versions[dock.versions.length - 1],
          type: T.hello,
          supportedVersions: [...dock.versions],
          app,
          capabilities: candidate.capabilities,
          // Dock 1.3: whether everything works inside this exact host (a hint for it, never a grant).
          fullApp: candidate.fullApp,
        }, candidate.origin);
      }
    });
  };
  dock.helloRetriesMs.forEach((delay) => setTimeout(hello, delay));
  // No welcome: SHIP's own slim row stays (frame.js), as for a host that doesn't dock it.
  const noWelcome = setTimeout(() => {
    if (!host) {
      frame.setHost(null);
    }
  }, dock.noWelcomeMs);
})();
