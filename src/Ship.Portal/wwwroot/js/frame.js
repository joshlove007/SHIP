// SHIP inside a portal's frame, and the password popups it opens. The server already rendered the page without SHIP's top
// bar when the browser asked for it as a frame (Sec-Fetch-Dest: iframe) and framing is allowed; this script:
// - double-checks that in the browser;
// - opens pages that take a password in a popup at SHIP's own address (Dock protocol §12.2), and goes on once the popup
//   says it's done, on a BroadcastChannel (never through window.opener, which COOP cuts off; an opener message is only a
//   fallback);
// - clears console pages for hosts allowed the console;
// - gives the Dock message layer (dock-ship.js) what it needs: the page's state, the host's theme, navigation and search
//   as the signed-in user. It never runs anything a host sends.
(() => {
  const root = document.documentElement;
  const AUTH_CHANNEL = 'ship-dock-auth';
  const POPUP_FLAG = 'ship-popup';
  const DONE = 'popup-done';

  const isDone = (data) => !!data && typeof data === 'object' && data.ship === DONE;
  const memory = () => {
    try {
      return window.sessionStorage;
    } catch {
      return null;
    }
  };
  const parse = (text, fallback) => {
    try {
      const value = JSON.parse(text);
      return value === null || value === undefined ? fallback : value;
    } catch {
      return fallback;
    }
  };

  // Dock protocol §9: a path on SHIP itself. 1 to 2,048 characters starting with one /, nothing at or below a space, no
  // DEL or backslash, and it must resolve to this origin (the parser drops tabs and newlines, so /\t/evil.example would
  // otherwise become //evil.example). Returns the resolved pathname and query, or null.
  const localPath = (path) => {
    if (typeof path !== 'string' || path.length < 1 || path.length > 2048 || path[0] !== '/' || path[1] === '/' || path[1] === '\\' ||
        /[\u0000-\u0020\u007f\\]/.test(path)) {
      return null;
    }

    try {
      const url = new URL(path, location.origin);
      // After dot segments collapse (/a/..//x.example), a path starting with // would be another host to the next parser.
      return url.origin === location.origin && !url.pathname.startsWith('//') ? `${url.pathname}${url.search}` : null;
    } catch {
      return null;
    }
  };

  // Pages a host may never send the frame to (FramePaths on the server): pages that take a password, pages that only open
  // top-level or set someone else's password, sign-in endpoints and sign-out, pairing, and quick actions (?do=). A host
  // allowed the account and password pages may open the change password page (never sign-in, sign-up or a set-password link).
  const PASSWORD_AREAS = ['/signin', '/password', '/forgot', '/register', '/set-password'];
  const HOST_PASSWORD_AREAS = ['/password'];
  const TOP_LEVEL_AREAS = ['/settings', '/setup', '/secure-account', '/admin/computers/bitlocker', '/connect', '/auth', '/admin/new', '/admin/import', '/admin/family'];
  const under = (path, area) => path === area || path.startsWith(`${area}/`);
  const strings = (value) => (Array.isArray(value) ? value.filter((item) => typeof item === 'string') : []);
  const accountOrigins = strings(parse(root.dataset.shipAccountOrigins, []));
  const accountConsoleOrigins = strings(parse(root.dataset.shipAccountConsoleOrigins, []));
  const refusesNavigation = (path, origin) => {
    const resolved = localPath(path);
    if (!resolved) {
      return true;
    }

    const url = new URL(resolved, location.origin);
    let bare;
    try {
      bare = decodeURIComponent(url.pathname).toLowerCase().replace(/\/+$/, '');
    } catch {
      return true;
    }

    const accountPages = typeof origin === 'string' && accountOrigins.includes(origin);
    const password = PASSWORD_AREAS.some((area) => under(bare, area)) && !(accountPages && HOST_PASSWORD_AREAS.some((area) => under(bare, area)));
    return password || TOP_LEVEL_AREAS.some((area) => under(bare, area)) ||
      (under(bare, '/admin/objects') && bare.endsWith('/delegate')) ||
      (under(bare, '/admin/users') && bare.endsWith('/copy')) ||
      [...url.searchParams.keys()].some((key) => key.toLowerCase() === 'do');
  };

  // Tells the frame that opened this popup that it's done: on the channel, and to the opener (SHIP's own origin only) if
  // there still is one.
  const signalDone = (kind) => {
    const message = { ship: DONE, kind };
    try {
      const channel = new BroadcastChannel(AUTH_CHANNEL);
      channel.postMessage(message);
      channel.close();
    } catch {
      // No BroadcastChannel: only the opener can hear it.
    }

    try {
      if (window.opener && window.opener !== window) {
        window.opener.postMessage(message, location.origin);
      }
    } catch {
      // The opener is gone (COOP); the channel carried it.
    }
  };

  // Top level: a page opened in a popup from a frame (marked once with ?ship-popup=1, remembered for the popup's later
  // pages) tells the frame when it reaches its success state. Sign-in's last page always does, and closes the popup.
  const topLevel = () => {
    const store = memory();
    if (new URLSearchParams(location.search).get(POPUP_FLAG) === '1') {
      store && store.setItem(POPUP_FLAG, '1');
    }

    const check = () => {
      const marker = document.querySelector('[data-ship-popup-done]');
      if (!marker) {
        return false;
      }

      const signIn = marker.dataset.shipPopupDone === 'signin';
      if (!signIn && !(store && store.getItem(POPUP_FLAG) === '1')) {
        return false;
      }

      store && store.removeItem(POPUP_FLAG);
      signalDone(signIn ? 'signin' : 'done');
      if (signIn) {
        setTimeout(() => window.close(), 100);
      } else {
        const close = document.querySelector('[data-ship-popup-close]');
        if (close) {
          close.hidden = false;
          close.addEventListener('click', () => window.close());
        }
      }

      return true;
    };

    if (!check() && store && store.getItem(POPUP_FLAG) === '1' && typeof MutationObserver === 'function') {
      // Live pages show their success state later.
      const observer = new MutationObserver(() => {
        if (check()) {
          observer.disconnect();
        }
      });
      observer.observe(document.documentElement, { subtree: true, childList: true });
    }
  };

  const framed = root.dataset.shipEmbed === 'framed';
  let bridge = null;
  let hostOrigin = null;
  const consoleOrigins = parse(root.dataset.shipConsoleOrigins, []);
  const bar = () => document.querySelector('[data-ship-framed-bar]');
  const app = parse(root.dataset.shipApp, {});
  const siteName = typeof app.name === 'string' ? app.name : '';

  // The page's title without " · SiteName".
  const title = () => {
    const text = typeof document.title === 'string' ? document.title.trim() : '';
    const suffix = ` · ${siteName}`;
    return siteName && text.endsWith(suffix) ? text.slice(0, -suffix.length) : text;
  };

  // The host this frame is in, as the browser says it (location.ancestorOrigins) or as a Dock host's welcome proved it
  // (event.origin); null when neither has (Firefox before the welcome).
  const knownHost = () => {
    const ancestor = location.ancestorOrigins && location.ancestorOrigins.length ? location.ancestorOrigins[0] : null;
    return hostOrigin || (typeof ancestor === 'string' ? ancestor : null);
  };
  const HINT = 'ship-frame-host';

  // The live page's .NET side learns the host a Dock welcome proved, for the audit trail of what's done in this frame.
  const tellHost = () => {
    if (bridge && hostOrigin) {
      Promise.resolve(bridge.invokeMethodAsync('HostWelcomed', hostOrigin)).catch(() => {});
    }
  };

  // A surface's dock:context (Dock 1.1 §8.3), already checked by dock-ship.js: kept until the live page connects.
  let context = null;
  const tellContext = () => {
    if (bridge && context) {
      Promise.resolve(bridge.invokeMethodAsync('SurfaceContext', context.subject)).catch(() => {});
    }
  };
  const pairedOrigins = () => [...strings(parse(root.dataset.shipDockHosts, []).map((host) => host && host.origin)), ...strings(consoleOrigins), ...accountOrigins];

  // Tells the server which host this frame is in, for the pages it loads by itself (FrameAncestors.HostHintCookie): their
  // CSP then names that host alone, and they may offer what that host is allowed. Grants nothing by itself: a wrong host
  // only gets the frame refused. Forgotten when the host isn't known, so another portal's frame never steers this one.
  // Only for a frame right under the portal's page: frame-ancestors is checked against every ancestor, so naming the
  // parent alone would shut out a page above it that's allowed too.
  // Over https the name carries the __Host- prefix, so no other site under the same domain can plant one (HostCookies).
  const hintName = () => (location.protocol === 'https:' ? `__Host-${HINT}` : HINT);
  const setHint = () => {
    let direct = false;
    try {
      direct = window.parent === window.top;
    } catch {
      direct = false;
    }

    const origin = direct ? knownHost() : null;
    const secure = location.protocol === 'https:' ? '; Secure' : '';
    try {
      document.cookie = origin && pairedOrigins().includes(origin)
        ? `${hintName()}=${encodeURIComponent(origin)}; Path=/; SameSite=Strict${secure}`
        : `${hintName()}=; Path=/; Max-Age=0; SameSite=Strict${secure}`;
    } catch {
      // No cookies: pages that need the host checked open in SHIP's own window, as before.
    }
  };

  const hintKept = (origin) => {
    try {
      return typeof document.cookie === 'string' && document.cookie.split(';').some((part) => part.trim() === `${hintName()}=${encodeURIComponent(origin)}`);
    } catch {
      return false;
    }
  };

  // What the host must be allowed for each kind of check.
  const checkLists = { console: () => strings(consoleOrigins), account: () => accountOrigins, 'account-console': () => accountConsoleOrigins };

  // Loads the page again (or, from the button page, the page itself) when the host is allowed it, so the browser checks
  // the host against that page's CSP: this grants nothing by itself. Once per page and minute, so it never loops. For the
  // console, Firefox doesn't tell a frame who its parent is, so with no Dock host to say so either, it tries too; pages
  // that take a password or set someone else's only ever load for a host known to be allowed them.
  const reloadFor = (kind, page) => {
    const list = checkLists[kind] ? checkLists[kind]() : [];
    const origin = knownHost();
    if (list.length === 0 || (origin && !list.includes(origin)) || (!origin && kind !== 'console')) {
      return false;
    }

    // Pages that need the host hint only load again when both the once-a-minute note and the hint can be kept: otherwise
    // the button page and the page would send the frame back and forth.
    const store = memory();
    if (!store && kind !== 'console') {
      return false;
    }

    const key = `ship-frame-check:${kind}:${page}`;
    const last = store ? store.getItem(key) : null;
    if (last !== null && Date.now() - Number(last) < 60000) {
      return false;
    }

    store && store.setItem(key, String(Date.now()));
    setHint();
    if (kind !== 'console' && !hintKept(origin)) {
      return false;
    }
    if (page === `${location.pathname}${location.search}`) {
      location.reload();
    } else {
      // The fragment goes along: a set-password link carries its token there.
      location.replace(`${page}${location.hash || ''}`);
    }

    return true;
  };

  // A page offering SHIP's own window stays hidden (dock-hint.js) only until it's clear this frame won't load the page
  // itself: no such offer, a reload under way, or a host known and not allowed it.
  const checkFrame = () => {
    const notice = document.querySelector('[data-ship-frame-check]');
    const reloading = !!notice && reloadFor(notice.dataset.shipFrameCheck, localPath(notice.dataset.shipFramePage) || `${location.pathname}${location.search}`);
    if (!reloading && (!notice || knownHost())) {
      delete root.dataset.shipFrameDeciding;
    }
  };

  window.shipFrame = {
    framed,
    localPath,
    refusesNavigation,
    consoleOrigins: Array.isArray(consoleOrigins) ? consoleOrigins.filter((origin) => typeof origin === 'string') : [],

    // The live page's .NET side (FramedBar), for search as the signed-in user. Plain-HTML pages have none.
    connect: (owner) => {
      bridge = owner;
      tellHost();
      tellContext();
    },
    disconnect: (owner) => {
      if (bridge === owner) {
        bridge = null;
      }
    },

    // What the page shows now: whether someone is signed in, SHIP's sections and the current one, the badge, the address
    // and the title. Read from FramedBar's data attributes, which the server keeps current.
    page: () => {
      const element = bar();
      const data = element ? element.dataset : {};
      const sections = parse(data.shipSections, []);
      return {
        signedIn: data.shipSignedIn === 'true',
        sections: Array.isArray(sections) ? sections : [],
        current: data.shipCurrent || null,
        badge: parse(data.shipBadge, null),
        path: `${location.pathname}${location.search}`,
        title: title(),
      };
    },

    // Calls back (at most every 50 ms) whenever the page changes: a navigation, a new title, the badge.
    watch: (callback) => {
      let pending = null;
      const observer = new MutationObserver(() => {
        if (pending === null) {
          pending = setTimeout(() => {
            pending = null;
            callback(window.shipFrame.page());
          }, 50);
        }
      });
      observer.observe(root, {
        subtree: true,
        childList: true,
        characterData: true,
        attributes: true,
        attributeFilter: ['data-ship-sections', 'data-ship-current', 'data-ship-badge', 'data-ship-signed-in', 'data-ship-path'],
      });
      return { stop: () => observer.disconnect() };
    },

    // A Dock host welcomed the page: a console page may be cleared for it, and when it shows SHIP's sections itself the
    // slim row hides (the account essentials move to the footer). Without sections granted, the row stays (§7).
    setHost: (origin, showsSections) => {
      hostOrigin = typeof origin === 'string' ? origin : null;
      delete root.dataset.shipDockPending;
      if (hostOrigin && showsSections) {
        root.dataset.shipHost = '1';
      } else {
        delete root.dataset.shipHost;
      }

      // Docked in a portal allowed the account and password pages, SHIP is part of the portal: no "Open in a new tab", no
      // apps of its own (the portal is the launcher), and Sign out on My profile (CSS on html[data-ship-docked]).
      if (hostOrigin && accountOrigins.includes(hostOrigin)) {
        root.dataset.shipDocked = '1';
      } else {
        delete root.dataset.shipDocked;
      }

      if (hostOrigin) {
        setHint();
        tellHost();
        checkFrame();
      }
    },

    // For a guarded click in a browser that can't say whether the button was in sight (click-guard.js): the live page asks
    // the person to confirm (a code from their authenticator app, or their current password). Resolves true when they did,
    // false when not, and null when there's no live page to ask yet.
    stepUp: () => (bridge
      ? Promise.resolve(bridge.invokeMethodAsync('StepUpForGuard')).then((confirmed) => confirmed === true, () => false)
      : Promise.resolve(null)),

    // The host's light or dark choice, for this page only: the palettes the server scoped to html[data-ship-host-theme]
    // take over, and SHIP's own theme cookie isn't touched.
    applyTheme: (mode) => {
      if (mode !== 'light' && mode !== 'dark') {
        return false;
      }

      root.dataset.shipHostTheme = mode;
      root.dataset.theme = mode;
      return true;
    },

    // Goes to a SHIP page a host asked for, unless it's one a host may never send the frame to: inside the live page when
    // there is one (like a click on a link), otherwise a page load (which asks for the page as a frame again).
    navigate: (path, origin) => {
      const resolved = localPath(path);
      if (!resolved || refusesNavigation(resolved, origin)) {
        return false;
      }

      const element = bar();
      if (element && element.dataset.shipLive === '1' && window.Blazor && typeof window.Blazor.navigateTo === 'function') {
        window.Blazor.navigateTo(resolved);
      } else {
        location.assign(resolved);
      }

      return true;
    },

    // SHIP's own search as the person signed in here (FramedBar.Search), covering what SHIP approved for that host.
    search: async (query, origin) => {
      if (!bridge || typeof query !== 'string') {
        return [];
      }

      const items = await bridge.invokeMethodAsync('Search', query, origin);
      return Array.isArray(items) ? items : [];
    },

    // A surface's context from its host: the subject's objectGUID, or null.
    surfaceContext: (subject) => {
      context = { subject: typeof subject === 'string' ? subject : null };
      tellContext();
    },

    // Set by the message layer: asked on Ctrl+K whether the host's palette takes it ('leave' to do nothing at all).
    onShortcut: null,
  };

  if (!framed) {
    // Rendered as a top-level page but shown inside another (an <object> or <embed>, or a browser that doesn't say what
    // it's loading): fail closed, with only a way to open SHIP in its own tab.
    if (window.top !== window.self) {
      root.dataset.shipUnframed = '1';
      const notice = document.createElement('div');
      notice.className = 'ship-unframed-notice';
      const text = document.createElement('p');
      text.textContent = "SHIP can't be shown here. Open it in its own tab.";
      const link = document.createElement('a');
      link.href = location.href;
      link.target = '_blank';
      link.rel = 'noopener';
      link.textContent = 'Open in a new tab';
      notice.append(text, link);
      document.body.append(notice);
      return;
    }

    // The button page in the whole window (a browser that didn't say what it was loading): go to the page itself.
    const button = document.querySelector('a[data-ship-popup-page]');
    if (button) {
      location.replace(`${localPath(button.dataset.shipPopupPage) || '/'}${location.hash}`);
      return;
    }

    topLevel();
    return;
  }

  // The server only renders this for a frame; a page that is the whole window after all gets its top bar back.
  if (window.top === window.self) {
    location.reload();
    return;
  }

  // A page that takes a password, replaced by a button: it opens the page in a popup (in the click handler itself, or
  // popup blockers step in), and this frame goes on once the popup says it's done. A blocked popup leaves the link's own
  // target=_blank: a new tab, which tells this frame the same way.
  let popup = null;
  const FINISHED = 'ship-popup-finished';
  // signedIn: a sign-in popup said it's done, or the person pressed "Finished? Reload" on the sign-in launcher (on a portal
  // on another site the popup's message can't reach this frame at all). Only then can being asked to sign in again mean
  // the browser kept SHIP's session out of the frame.
  const finish = (signedIn) => {
    const link = document.querySelector('a[data-ship-popup]') || document.querySelector('form[data-ship-popup]');
    const store = memory();
    if (signedIn && link && link.dataset.shipPopupKind === 'signin') {
      store && store.setItem(FINISHED, String(Date.now()));
    }

    location.assign(link && localPath(link.dataset.shipPopup) ? localPath(link.dataset.shipPopup) : '/');
  };

  // A page's own fragment goes along to the popup (a set-password link carries its token there), on the new-tab fallback too.
  const launcher = document.querySelector('a[data-ship-popup][href]');
  if (launcher && location.hash) {
    launcher.setAttribute('href', `${launcher.getAttribute('href').split('#')[0]}${location.hash}`);
  }

  // Asked to sign in again right after a popup said it was done: on a portal on another site the browser keeps SHIP's
  // session cookie out of the frame, so say so and offer SHIP in its own tab.
  const finishedAt = memory() ? Number(memory().getItem(FINISHED)) : 0;
  if (finishedAt) {
    memory().removeItem(FINISHED);
    const crossSite = document.querySelector('[data-ship-popup-cross-site]');
    if (crossSite && launcher && launcher.dataset.shipPopupKind === 'signin' && Date.now() - finishedAt < 60000) {
      crossSite.hidden = false;
    }
  }
  try {
    const channel = new BroadcastChannel(AUTH_CHANNEL);
    channel.onmessage = (event) => {
      if (isDone(event.data) && (document.querySelector('a[data-ship-popup]') || document.querySelector('form[data-ship-popup]'))) {
        finish(event.data.kind === 'signin');
      }
    };
  } catch {
    // The opener message (and "Finished? Reload") remain.
  }

  window.addEventListener('message', (event) => {
    if (popup && event.source === popup && event.origin === location.origin && isDone(event.data)) {
      finish(event.data.kind === 'signin');
    }
  });

  document.addEventListener('click', (event) => {
    const target = event.target instanceof Element ? event.target : null;
    const reload = target && target.closest('[data-ship-popup-reload]');
    if (reload) {
      finish(true);
      return;
    }

    const link = target && target.closest('a[data-ship-popup][href]');
    if (!link || event.button !== 0 || event.ctrlKey || event.metaKey || event.shiftKey || event.altKey) {
      return;
    }

    const raw = link.getAttribute('href') || '';
    const href = localPath(raw.split('#')[0]);
    if (!href) {
      return;
    }

    const hash = raw.includes('#') ? raw.slice(raw.indexOf('#')) : '';
    popup = window.open(`${href}${hash}`, 'ship-popup', 'popup,width=520,height=760');
    if (popup) {
      event.preventDefault();
    }

    const again = document.querySelector('[data-ship-popup-reload]');
    if (again) {
      again.hidden = false;
    }
  }, true);

  // A form that starts a sign-in elsewhere (Sign in with Microsoft is a POST, never a link) posts into the same small
  // window, opened here first so it's a popup rather than a tab; with popups blocked, the form's own target opens a tab.
  document.addEventListener('submit', (event) => {
    const form = event.target instanceof Element ? event.target.closest('form[data-ship-popup]') : null;
    if (!form) {
      return;
    }

    popup = window.open('', 'ship-popup', 'popup,width=520,height=760') || popup;
    form.setAttribute('target', 'ship-popup');
  }, true);

  // Every page this frame loads from here says which host it's in (or that it isn't known).
  // The frame someone is using says so again, in case another portal's frame of SHIP said otherwise meanwhile.
  setHint();
  window.addEventListener('focus', setHint);
  window.addEventListener('beforeunload', setHint);
  document.addEventListener('pointerdown', setHint, true);

  // A page reached inside the live page (no new load) shows its notice later.
  checkFrame();
  window.shipFrame.watch(checkFrame);
})();
