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
  // otherwise become //evil.example). Returns the resolved pathname and query, or null; a popup return can keep its fragment.
  const localPath = (path, withFragment = false) => {
    if (typeof path !== 'string' || path.length < 1 || path.length > 2048 || path[0] !== '/' || path[1] === '/' || path[1] === '\\' ||
        /[\u0000-\u0020\u007f\\]/.test(path)) {
      return null;
    }

    try {
      const url = new URL(path, location.origin);
      // After dot segments collapse (/a/..//x.example), a path starting with // would be another host to the next parser.
      const hash = withFragment && path.includes('#') ? path.slice(path.indexOf('#')) : '';
      return url.origin === location.origin && !url.pathname.startsWith('//') ? `${url.pathname}${url.search}${hash}` : null;
    } catch {
      return null;
    }
  };

  // Pages a host may never send the frame to (FramePaths on the server): pages that take a password, pages that only open
  // where everything works or set someone else's password, sign-in endpoints and sign-out, pairing, and quick actions
  // (?do=). A host allowed the account and password pages may open the change password page (never sign-in, sign-up or a
  // set-password link); a host where everything works may open every page but pairing, the sign-in endpoints (Microsoft,
  // sign-out) and quick actions.
  const PASSWORD_AREAS = ['/signin', '/password', '/forgot', '/register', '/set-password'];
  const HOST_PASSWORD_AREAS = ['/password'];
  const NEVER_AREAS = ['/connect', '/auth', '/oidc', '/.well-known/openid-configuration'];
  const LINK_AREAS = ['/secure-account'];
  const FULL_APP_AREAS = ['/settings', '/setup', '/admin/computers/bitlocker', '/admin/new', '/admin/users/new', '/admin/import', '/admin/family'];
  const under = (path, area) => path === area || path.startsWith(`${area}/`);
  const strings = (value) => (Array.isArray(value) ? value.filter((item) => typeof item === 'string') : []);
  const accountOrigins = strings(parse(root.dataset.shipAccountOrigins, []));
  const accountConsoleOrigins = strings(parse(root.dataset.shipAccountConsoleOrigins, []));
  const fullAppOrigins = strings(parse(root.dataset.shipFullAppOrigins, []));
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
    const listed = (areas) => areas.some((area) => under(bare, area));
    const full = typeof origin === 'string' && fullAppOrigins.includes(origin);
    const restricted = !full && (password || listed(LINK_AREAS) || listed(FULL_APP_AREAS) ||
      (under(bare, '/admin/objects') && bare.endsWith('/delegate')) ||
      (under(bare, '/admin/users') && bare.endsWith('/copy')));
    return listed(NEVER_AREAS) || restricted ||
      [...url.searchParams.keys()].some((key) => key.toLowerCase() === 'do');
  };

  // What SHIP tells a host about an address (dock:location, dock:open), which the host may put in its own address bar:
  // never a token or secret. Pages that sign in, take a password, carry a link's token or set SHIP up give their path
  // alone; every other page keeps only the listed query values (searches, tabs, pages and filters), so a parameter added
  // later is withheld until it's listed. A fragment (a set-password link's token) is never sent.
  const HOST_QUERY = ['q', 'page', 'tab', 'type', 'from', 'to', 'feature', 'outcome', 'actor', 'object', 'text', 'days', 'os', 'in', 'adv',
    'inactive', 'never', 'expired', 'users', 'computers', 'disabled'];
  const PATH_ONLY_AREAS = [...PASSWORD_AREAS, ...LINK_AREAS, ...NEVER_AREAS, '/setup'];
  const decoded = (text) => {
    try {
      return decodeURIComponent(text.replace(/\+/g, ' '));
    } catch {
      return null;
    }
  };
  const hostPath = (path) => {
    const resolved = localPath(path);
    if (!resolved) {
      return null;
    }

    const url = new URL(resolved, location.origin);
    const bare = (decoded(url.pathname) || '').toLowerCase().replace(/\/+$/, '');
    // The button page's address holds the page it stands for (with any token): that page's address is what counts.
    if (bare === '/in-own-window') {
      const target = url.searchParams.get('page');
      return target && !target.toLowerCase().startsWith('/in-own-window') ? hostPath(target.split('#')[0]) : url.pathname;
    }
    if (!decoded(url.pathname) || PATH_ONLY_AREAS.some((area) => under(bare, area))) {
      return url.pathname;
    }

    const kept = url.search.slice(1).split('&').filter((part) => {
      const name = decoded(part.split('=')[0]);
      return name !== null && HOST_QUERY.includes(name.toLowerCase());
    });
    return kept.length ? `${url.pathname}?${kept.join('&')}` : url.pathname;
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
  // The tab the welcoming host says is SHIP's (welcome.host.tab), as it came; null when it gave none.
  let hostTab = null;
  const tellHost = () => {
    if (bridge && hostOrigin) {
      Promise.resolve(bridge.invokeMethodAsync('HostWelcomed', hostOrigin, hostTab)).catch(() => {});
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
  const checkLists = {
    console: () => strings(consoleOrigins), account: () => accountOrigins, 'account-console': () => accountConsoleOrigins,
    'full-app': () => fullAppOrigins,
  };

  // Loads the page again (or, from the button page, the page itself) when the host is allowed it, so the browser checks
  // the host against that page's CSP: this grants nothing by itself. Once per page in 10 seconds, so it never loops. For the
  // console, Firefox doesn't tell a frame who its parent is, so with no Dock host to say so either, it tries too; pages
  // that take a password or set someone else's only ever load for a host known to be allowed them.
  const reloadFor = (kind, page) => {
    const list = checkLists[kind] ? checkLists[kind]() : [];
    const origin = knownHost();
    if (list.length === 0 || (origin && !list.includes(origin)) || (!origin && kind !== 'console')) {
      return false;
    }

    // Pages that need the host hint only load again when both the note of the last time and the hint can be kept: otherwise
    // the button page and the page would send the frame back and forth.
    const store = memory();
    if (!store && kind !== 'console') {
      return false;
    }

    // A loop comes back at once; a portal loading the button page again later (its reload, or Back) mustn't be left on it.
    const key = `ship-frame-check:${kind}:${page}`;
    const last = store ? store.getItem(key) : null;
    if (last !== null && Date.now() - Number(last) < 10000) {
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
  // itself: no such offer, a reload under way (true), or a host known and not allowed it.
  const checkFrame = () => {
    const notice = document.querySelector('[data-ship-frame-check]');
    const reloading = !!notice && reloadFor(notice.dataset.shipFrameCheck, localPath(notice.dataset.shipFramePage) || `${location.pathname}${location.search}`);
    if (!reloading && (!notice || knownHost())) {
      delete root.dataset.shipFrameDeciding;
    }

    return reloading;
  };

  // "Sign people in automatically" (data-ship-silent, on a framed sign-in page or surface with nobody signed in): a hidden
  // frame asks Microsoft without showing anything. Only a sign-in moves this page on; when Microsoft needs the person, or
  // the browser keeps cookies out of this frame, the page stays as it is, with its button.
  const SILENT_DONE = 'silent-done';
  const SILENT_STARTED = 'ship-silent-started';
  // Set when a silent sign-in goes on to its second step, so the page that step ends on can tell the other frames.
  const SILENT_STEP = 'ship-silent-step';
  let silentDone = false;
  const isSignedIn = () => {
    const element = bar();
    return !!element && element.dataset.shipSignedIn === 'true';
  };

  // Goes where a silent sign-in leads. When that's this page again, a reload keeps its #fragment.
  const goSignedIn = (target) => {
    if (target.split('#')[0] === `${location.pathname}${location.search}`) {
      location.reload();
    } else {
      location.replace(target);
    }
  };

  // Tells SHIP's other frames that there's a session now.
  const announceSignedIn = () => {
    silentDone = true;
    try {
      const channel = new BroadcastChannel(AUTH_CHANNEL);
      channel.postMessage({ ship: SILENT_DONE });
      channel.close();
    } catch {
      // They find out when they next load.
    }
  };

  // Whether this frame keeps SameSite=Lax cookies, as SHIP's sign-in needs (not on a portal on another site).
  const laxCookiesKept = () => {
    const probe = 'ship-silent-probe';
    const secure = location.protocol === 'https:' ? '; Secure' : '';
    try {
      document.cookie = `${probe}=1; Path=/; SameSite=Lax${secure}`;
      const kept = document.cookie.split(';').some((part) => part.trim() === `${probe}=1`);
      document.cookie = `${probe}=; Path=/; Max-Age=0; SameSite=Lax${secure}`;
      return kept;
    } catch {
      return false;
    }
  };

  const signInSilently = () => {
    const path = localPath(root.dataset.shipSilent);
    const store = memory();
    // One at a time: two surfaces on one portal page would otherwise overwrite each other's flow.
    const last = store ? Number(store.getItem(SILENT_STARTED)) : 0;
    if (!path || (last && Date.now() - last < 60000) || !laxCookiesKept()) {
      return;
    }

    store && store.setItem(SILENT_STARTED, String(Date.now()));
    const frame = document.createElement('iframe');
    frame.hidden = true;
    frame.onload = () => {
      let next;
      try {
        next = frame.contentDocument.documentElement.dataset.shipSilentResult;
      } catch {
        // Not SHIP's page (Microsoft's, or an error): nothing to do.
        return;
      }

      const target = next ? localPath(next, true) : null;
      const secondStep = !!target && under(target.split(/[?#]/)[0], '/signin');
      // A second step takes a code, which only a frame in a host allowed the password pages may ask for.
      if (!target || (secondStep && !accountOrigins.includes(knownHost()))) {
        return;
      }

      // No session yet with a second step to come.
      if (secondStep) {
        store && store.setItem(SILENT_STEP, String(Date.now()));
      } else {
        announceSignedIn();
      }

      goSignedIn(target);
    };
    frame.src = path;
    document.body.append(frame);
  };

  // A host's accent (Dock §8.1) becomes SHIP's accent the way ShipTheme.cs makes an admin's: shaded until it shows against
  // the page (a lighter shade in dark mode), the text that reads on it, and the end of the button gradient. Keep the two in
  // step (DockScriptTests compares them). Set on <html> itself, so it wins over the palettes and leaves no preference behind.
  const WHITE = '#ffffff';
  const NAVY = '#0f172a';
  const BLACK = '#000000';
  const channels = (color) => [1, 3, 5].map((at) => parseInt(color.slice(at, at + 2), 16));
  const hexOf = (rgb) => `#${rgb.map((value) => value.toString(16).padStart(2, '0')).join('')}`;
  // .NET's Math.Round: a half goes to the even neighbour.
  const roundEven = (value) => {
    const down = Math.floor(value);
    const rest = value - down;
    return rest > 0.5 || (rest === 0.5 && down % 2 !== 0) ? down + 1 : down;
  };
  const blend = (from, to, amount) => {
    const [a, b] = [channels(from), channels(to)];
    return hexOf(a.map((start, at) => roundEven(start + ((b[at] - start) * amount))));
  };
  const luminance = (color) => {
    const [r, g, b] = channels(color).map((value) => {
      const c = value / 255;
      return c <= 0.03928 ? c / 12.92 : Math.pow((c + 0.055) / 1.055, 2.4);
    });
    return (0.2126 * r) + (0.7152 * g) + (0.0722 * b);
  };
  const contrast = (first, second) => {
    const [a, b] = [luminance(first), luminance(second)];
    return (Math.max(a, b) + 0.05) / (Math.min(a, b) + 0.05);
  };
  const readableTextOn = (color) => {
    const text = contrast(color, WHITE) >= contrast(color, NAVY) ? WHITE : NAVY;
    return contrast(color, text) < 4.5 && contrast(color, BLACK) > contrast(color, text) ? BLACK : text;
  };
  const shade = (color, toward, background) => {
    let shaded = color;
    for (let step = 1; step <= 20 && contrast(shaded, background) < 3; step++) {
      shaded = blend(color, toward, step * 0.05);
    }

    return shaded;
  };
  const gradientEnd = (primary, text, teal) => {
    for (let step = 0; step <= 20; step++) {
      if (contrast(blend(primary, teal, step / 20), text) < 4.5) {
        return primary;
      }
    }

    return teal;
  };
  const accentTokens = (accent, dark) => {
    const primary = dark ? shade(blend(accent, WHITE, 0.35), WHITE, '#111a2e') : shade(accent, BLACK, '#f6f8fb');
    const text = readableTextOn(primary);
    return { primary, text, secondary: gradientEnd(primary, text, text === WHITE ? '#0f766e' : dark ? '#2dd4bf' : '#0d9488') };
  };

  // MudBlazor's lighter and darker shades: the color's HSL lightness moved by 0.075.
  const lightness = (color, amount) => {
    const [r, g, b] = channels(color).map((value) => value / 255);
    const max = Math.max(r, g, b);
    const min = Math.min(r, g, b);
    const l = (max + min) / 2;
    const d = max - min;
    const s = d === 0 ? 0 : d / (1 - Math.abs((2 * l) - 1));
    const h = d === 0 ? 0 : max === r ? (((g - b) / d) + 6) % 6 : max === g ? ((b - r) / d) + 2 : ((r - g) / d) + 4;
    const nl = Math.min(1, Math.max(0, l + amount));
    const c = (1 - Math.abs((2 * nl) - 1)) * s;
    const x = c * (1 - Math.abs((h % 2) - 1));
    const [r1, g1, b1] = h < 1 ? [c, x, 0] : h < 2 ? [x, c, 0] : h < 3 ? [0, c, x] : h < 4 ? [0, x, c] : h < 5 ? [x, 0, c] : [c, 0, x];
    const m = nl - (c / 2);
    return `rgb(${[r1, g1, b1].map((value) => Math.round((value + m) * 255)).join(',')})`;
  };
  const paletteVariables = (name, color, text) => {
    const rgb = channels(color).join(',');
    return {
      [`--mud-palette-${name}`]: color,
      [`--mud-palette-${name}-rgb`]: rgb,
      [`--mud-palette-${name}-text`]: text,
      [`--mud-palette-${name}-darken`]: lightness(color, -0.075),
      [`--mud-palette-${name}-lighten`]: lightness(color, 0.075),
      [`--mud-palette-${name}-hover`]: `rgba(${rgb},0.06)`,
    };
  };
  const accentVariables = (accent, dark) => {
    const tokens = accentTokens(accent, dark);
    return {
      ...paletteVariables('primary', tokens.primary, tokens.text),
      ...paletteVariables('secondary', tokens.secondary, tokens.text),
      // As ShipTheme.AccentActionCss: filled main buttons in the accent's own gradient.
      '--ship-action-start': 'var(--mud-palette-primary)',
      '--ship-action-end': 'var(--mud-palette-secondary)',
      '--ship-action-text': 'var(--mud-palette-primary-text)',
      '--ship-action-hover': 'brightness(1.08)',
    };
  };
  let accentSet = [];
  const showAccent = (accent, mode) => {
    const style = root.style;
    if (!style) {
      return;
    }

    accentSet.forEach((name) => style.removeProperty(name));
    accentSet = [];
    if (accent) {
      Object.entries(accentVariables(accent, mode === 'dark')).forEach(([name, value]) => {
        style.setProperty(name, value);
        accentSet.push(name);
      });
    }
  };

  // Buttons on plain pages that only work where everything works (the "Wasn't me" link): held until the welcome of such a
  // host (Dock 1.3 §12.2), since there's no live page to check it.
  const holdFullAppButtons = () => {
    const buttons = typeof document.querySelectorAll === 'function' ? document.querySelectorAll('[data-ship-full-app-only]') : [];
    const allowed = typeof hostOrigin === 'string' && fullAppOrigins.includes(hostOrigin);
    for (const button of buttons) {
      button.disabled = !allowed;
    }
  };

  let lastChanged = null;

  window.shipFrame = {
    framed,
    localPath,
    hostPath,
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
        // The signed-in account's objectGUID (absent for a session from before the ticket carried it).
        person: typeof data.shipPerson === 'string' && data.shipPerson ? data.shipPerson : null,
        sections: Array.isArray(sections) ? sections : [],
        current: data.shipCurrent || null,
        badge: parse(data.shipBadge, null),
        path: hostPath(`${location.pathname}${location.search}`) || '/',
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
    setHost: (origin, showsSections, tab) => {
      hostOrigin = typeof origin === 'string' ? origin : null;
      hostTab = hostOrigin && typeof tab === 'string' ? tab : null;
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

      holdFullAppButtons();
    },

    // For a guarded click in a browser that can't say whether the button was in sight (click-guard.js): the live page asks
    // the person to confirm (a code from their authenticator app, or their current password). Resolves true when they did,
    // false when not, and null when there's no live page to ask yet.
    // The click guard let a click through (click-guard.js): tells the live page's server, which sends a framed sensitive change
    // only with that pass (FrameGuard). Sent before Blazor sees the click, on the same connection. False with no live page yet.
    guardPassed: (visible, spared) => {
      if (!bridge) {
        return false;
      }

      Promise.resolve(bridge.invokeMethodAsync('GuardPassed', visible === true, spared === true)).catch(() => {});
      return true;
    },

    stepUp: () => (bridge
      ? Promise.resolve(bridge.invokeMethodAsync('StepUpForGuard')).then((confirmed) => confirmed === true, () => false)
      : Promise.resolve(null)),

    // The host's light or dark choice, for this page only: the palettes the server scoped to html[data-ship-host-theme]
    // take over, and SHIP's own theme cookie isn't touched. With the host's accent (#rrggbb in lower case, anything else
    // ignored) SHIP's accent follows it on this page too; without one, SHIP's own comes back.
    applyTheme: (mode, accent) => {
      if (mode !== 'light' && mode !== 'dark') {
        return false;
      }

      root.dataset.shipHostTheme = mode;
      root.dataset.theme = mode;
      showAccent(typeof accent === 'string' && /^#[0-9a-f]{6}$/.test(accent) ? accent : null, mode);
      return true;
    },

    // Docked for someone other than the person signed in here (Dock A18): the page shows "You're signed in as" with
    // "Switch account" instead (CSS on html[data-ship-other-person]). Docked for the same person (both known), the footer
    // leaves out its own "Signed in as" (html[data-ship-same-person]).
    setOtherPerson: (other, same) => {
      if (other) {
        root.dataset.shipOtherPerson = '1';
      } else {
        delete root.dataset.shipOtherPerson;
      }

      if (same === true) {
        root.dataset.shipSamePerson = '1';
      } else {
        delete root.dataset.shipSamePerson;
      }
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

    // A save the live page made (DockChanges), for the message layer to tell the host. Kept until that layer is there.
    changed: (kind, id) => {
      lastChanged = [kind, id];
      window.shipFrame.takeChanged();
    },
    takeChanged: () => {
      if (window.shipFrame.onChanged && lastChanged) {
        window.shipFrame.onChanged(...lastChanged);
        lastChanged = null;
      }
    },
    onChanged: null,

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

    const target = link && localPath(link.dataset.shipPopup, true);
    location.assign(target || '/');
  };

  // A page's own fragment goes along to the popup (a set-password link carries its token there), on the new-tab fallback too.
  const launcher = document.querySelector('a[data-ship-popup][href]');
  if (launcher && location.hash) {
    launcher.setAttribute('href', `${launcher.getAttribute('href').split('#')[0]}${location.hash}`);
  }

  // Asked to sign in again right after a popup said it was done: on a portal on another site the browser keeps SHIP's
  // session cookie out of the frame, so say so and offer SHIP in its own tab. Only for this page, which may render its
  // sign-in prompt later (a Dock surface's live page): checked now and whenever the page changes, within the minute.
  let finishedAt = memory() ? Number(memory().getItem(FINISHED)) : 0;
  if (finishedAt) {
    memory().removeItem(FINISHED);
  }

  const showCrossSite = () => {
    if (!finishedAt) {
      return;
    }

    if (Date.now() - finishedAt >= 60000) {
      finishedAt = 0;
      return;
    }

    const link = document.querySelector('a[data-ship-popup][href]');
    const crossSite = document.querySelector('[data-ship-popup-cross-site]');
    if (crossSite && link && link.dataset.shipPopupKind === 'signin') {
      finishedAt = 0;
      crossSite.hidden = false;
    }
  };
  showCrossSite();
  try {
    const channel = new BroadcastChannel(AUTH_CHANNEL);
    channel.onmessage = (event) => {
      if (isDone(event.data) && (document.querySelector('a[data-ship-popup]') || document.querySelector('form[data-ship-popup]'))) {
        finish(event.data.kind === 'signin');
      } else if (event.data && event.data.ship === SILENT_DONE && !silentDone && !isSignedIn()) {
        // Another frame signed in without asking. A page that offers to (never one asking again) goes on to what it was
        // for; a surface shows the person.
        const offer = root.dataset.shipSilent;
        const target = offer ? localPath(new URL(offer, location.origin).searchParams.get('returnUrl'), true) : null;
        if (target) {
          goSignedIn(target);
        } else if (root.dataset.shipSurface) {
          location.reload();
        }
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
    const again = document.querySelector('[data-ship-popup-reload]');
    if (again) {
      again.hidden = false;
    }
  }, true);

  // Every page this frame loads from here says which host it's in (or that it isn't known).
  // The frame someone is using says so again, in case another portal's frame of SHIP said otherwise meanwhile.
  setHint();
  window.addEventListener('focus', setHint);
  window.addEventListener('beforeunload', setHint);
  document.addEventListener('pointerdown', setHint, true);

  // A page reached inside the live page (no new load) shows its notice later.
  holdFullAppButtons();
  // The second step of a silent sign-in ended here (within the 10 minutes it may take): now there's a session to tell of.
  const stepped = memory() && memory().getItem(SILENT_STEP);
  if (stepped && isSignedIn()) {
    memory().removeItem(SILENT_STEP);
    if (Date.now() - Number(stepped) < 600000) {
      announceSignedIn();
    }
  }

  // A card that signed itself in on its way here (to Microsoft and back in its own frame): the other frames hear of it, and
  // the mark leaves the address.
  const params = new URLSearchParams(location.search);
  if (root.dataset.shipSurface && params.get('auto') === 'done') {
    params.delete('auto');
    const rest = params.toString();
    history.replaceState(history.state, '', `${location.pathname}${rest ? `?${rest}` : ''}${location.hash}`);
    if (isSignedIn()) {
      announceSignedIn();
    }
  }

  // Not while this frame loads the page again for its host.
  if (!checkFrame() && root.dataset.shipSilent) {
    signInSilently();
  }

  window.shipFrame.watch(checkFrame);
  window.shipFrame.watch(showCrossSite);
})();
