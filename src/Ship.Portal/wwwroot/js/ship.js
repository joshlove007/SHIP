// The theme cookies the server reads to render the right theme from the first paint (see ThemePreference.cs).
const themeCookie = (name, value) => {
  const secure = window.location && window.location.protocol === 'https:' ? '; secure' : '';
  document.cookie = `${name}=${value}; path=/; max-age=31536000; samesite=lax${secure}`;
};

// The file name a download's Content-Disposition gives (filename*, else filename), or '' to let the browser choose.
const downloadName = (header) => {
  if (!header) {
    return '';
  }

  const encoded = /filename\*\s*=\s*UTF-8''([^;]+)/i.exec(header);
  if (encoded) {
    try {
      return decodeURIComponent(encoded[1].trim());
    } catch {
      // Not valid percent-encoding; try the plain name.
    }
  }

  const plain = /filename\s*=\s*"?([^";]*)"?/i.exec(header);
  return plain ? plain[1].trim() : '';
};

window.ship = {
  copyText: (text) => navigator.clipboard.writeText(text),

  // Remembers light or dark chosen with the theme menu, and marks the page so its background matches at once. System
  // forgets the choice, so the device decides again (noted for the server like on every page).
  setTheme: (mode) => {
    if (mode === 'system') {
      const secure = window.location && window.location.protocol === 'https:' ? '; secure' : '';
      document.cookie = `ship-theme=; path=/; max-age=0; samesite=lax${secure}`;
      const device = typeof window.matchMedia === 'function' && window.matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light';
      themeCookie('ship-theme-system', device);
      window.ship.showTheme(device);
      return;
    }

    if (mode !== 'dark' && mode !== 'light') {
      return;
    }

    themeCookie('ship-theme', mode);
    window.ship.showTheme(mode);
  },

  // Marks the page as light or dark (its background before MudBlazor's palette applies) without remembering a choice. A
  // home portal's choice (frame.js, data-ship-host-theme) wins on a framed page.
  showTheme: (mode) => {
    if ((mode === 'dark' || mode === 'light') && !document.documentElement.dataset.shipHostTheme) {
      document.documentElement.dataset.theme = mode;
    }
  },

  // Posts the file chosen in a file input as a form upload, so images never travel over the Blazor connection.
  // Returns { ok, status, message, id } for the page to act on (id: what the server stored, when it says).
  uploadFile: async (input, url, tokenField, token, field) => {
    const file = input.files && input.files[0];
    input.value = '';
    if (!file) {
      return { ok: false, status: 0, message: null, id: null };
    }

    const form = new FormData();
    form.append(tokenField, token);
    form.append(field, file, file.name);
    try {
      const response = await fetch(url, { method: 'POST', body: form, credentials: 'same-origin', headers: { Accept: 'application/json' } });
      let message = null;
      let id = null;
      try {
        const body = await response.json();
        message = body.message || null;
        id = typeof body.id === 'string' ? body.id : null;
      } catch {
        // Not JSON (for example a proxy error page).
      }

      return { ok: response.ok, status: response.status, message, id };
    } catch {
      return { ok: false, status: 0, message: "The upload didn't reach SHIP. Check your connection and try again.", id: null };
    }
  },

  // Downloads a file from this site without leaving the page. It's a form post with the antiforgery token, never a GET
  // (another page can make the browser GET any address, and downloads make the broker work and are often audited).
  // Returns { ok, status, message } for the page to act on: message is the server's own text when the answer isn't a file.
  download: async (url, tokenField, token) => {
    let response;
    try {
      const form = new FormData();
      form.append(tokenField, token);
      // Not following redirects: one is the sign-in page (the session ended), which mustn't be saved as the file.
      response = await fetch(url, { method: 'POST', body: form, credentials: 'same-origin', redirect: 'manual' });
    } catch {
      return { ok: false, status: 0, message: "The download didn't reach SHIP. Check your connection and try again." };
    }

    if (response.type === 'opaqueredirect') {
      return { ok: false, status: 401, message: null };
    }

    if (!response.ok) {
      let message = null;
      try {
        message = (await response.text()).trim().slice(0, 500) || null;
      } catch {
        // No readable text; the status says enough.
      }

      return { ok: false, status: response.status, message };
    }

    let blob;
    try {
      blob = await response.blob();
    } catch {
      return { ok: false, status: response.status, message: 'The download was cut off before it finished. Try again.' };
    }

    const href = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = href;
    link.download = downloadName(response.headers.get('Content-Disposition'));
    link.hidden = true;
    document.body.appendChild(link);
    link.click();
    link.remove();
    // Later than saveText: a large file may still be read from the blob after the click.
    setTimeout(() => URL.revokeObjectURL(href), 60000);
    return { ok: true, status: response.status, message: null };
  },

  // Saves text the page already has (an import's results) as a file, without sending it anywhere: a blob URL, clicked
  // and revoked at once.
  saveText: (name, type, text) => {
    const url = URL.createObjectURL(new Blob([text], { type }));
    const link = document.createElement('a');
    link.href = url;
    link.download = name;
    link.hidden = true;
    document.body.appendChild(link);
    link.click();
    link.remove();
    setTimeout(() => URL.revokeObjectURL(url), 0);
  },

  // Remembers a choice in this browser (a cookie the server reads when it renders the page), such as hiding a card.
  rememberChoice: (name, days) => {
    if (!/^[a-z_]+$/.test(name)) {
      return;
    }

    const secure = location.protocol === 'https:' ? '; Secure' : '';
    document.cookie = `${name}=1; Path=/; Max-Age=${Math.floor(days * 86400)}; SameSite=Lax${secure}`;
  },

  // Whether rememberChoice stored this choice, for a page that wasn't rendered from a request (in-app navigation).
  hasChoice: (name) => document.cookie.split('; ').some((cookie) => cookie.startsWith(`${name}=`)),

  // Opens a (visually hidden) file input's picker from a real button, so it works from the keyboard too.
  openFilePicker: (input) => input.click(),

  // The browser's time zone: its name and how many minutes it is ahead of UTC right now.
  timeZone: () => ({ name: Intl.DateTimeFormat().resolvedOptions().timeZone || '', offset: -new Date().getTimezoneOffset() }),

  // Milliseconds since 1970 of the local midnight that ends the given day ("End of" a date, the way ADUC stores account expiry).
  endOfLocalDay: (year, month, day) => new Date(year, month - 1, day + 1).getTime(),

  // The local date and time of a moment (milliseconds since 1970): [year, month, day, hour, minute].
  localParts: (ms) => {
    const date = new Date(ms);
    return [date.getFullYear(), date.getMonth() + 1, date.getDate(), date.getHours(), date.getMinutes()];
  },

  // Submits a form the way its own submit button would (the phone account menu's Sign out posts the antiforgery form).
  submitForm: (form) => form.requestSubmit(),

  // After a save that found problems: scrolls to the first setting that shows one (the innermost, when a group holds it)
  // and puts the cursor in it, so the admin doesn't have to hunt for it. False when nothing shows a problem.
  revealFirstError: (container) => {
    const root = container && typeof container.querySelector === 'function' ? container : document;
    let bad = root.querySelector('.ship-setting.has-error') || root.querySelector('[aria-invalid="true"]');
    if (!bad) {
      return false;
    }

    for (let inner = bad.querySelector('.ship-setting.has-error'); inner; inner = inner.querySelector('.ship-setting.has-error')) {
      bad = inner;
    }

    const reduce = typeof window.matchMedia === 'function' && window.matchMedia('(prefers-reduced-motion: reduce)').matches;
    bad.scrollIntoView({ block: 'center', behavior: reduce ? 'auto' : 'smooth' });
    const focusable = 'input:not([type="hidden"]):not([disabled]), textarea:not([disabled]), select:not([disabled]), button:not([disabled])';
    const target = bad.matches(focusable) ? bad : bad.querySelector(focusable);
    if (target) {
      target.focus({ preventScroll: true });
    }

    return true;
  },

  // Whether a media query matches now, for layouts that change behaviour on a phone (the logon hours grid turns sideways).
  matchesMedia: (query) => window.matchMedia(query).matches,

  // Tells a component (a .NET object) when a media query starts or stops matching, by calling the named method with the
  // new answer. Returns { stop } to remove the listener when the component goes.
  watchMedia: (query, owner, method) => {
    const list = window.matchMedia(query);
    const onChange = (event) => owner.invokeMethodAsync(method, event.matches);
    list.addEventListener('change', onChange);
    return { stop: () => list.removeEventListener('change', onChange) };
  },

  // Back on a list from one of its objects: that object's row in view and its link focused, so the admin carries on from
  // where they were. The rows mark their link with data-ship-row.
  revealRow: (id) => {
    const link = document.querySelector(`[data-ship-row="${CSS.escape(id)}"]`);
    if (link) {
      link.scrollIntoView({ block: 'center' });
      link.focus({ preventScroll: true });
    }
  },

  // Focuses the first input in a container, but only with a mouse or trackpad: on a touch screen focusing a search box
  // opens the keyboard over the list the person came to look at.
  focusIfFinePointer: (container) => {
    const input = container && container.querySelector('input, textarea');
    if (input && window.matchMedia('(pointer: fine)').matches) {
      input.focus();
    }
  },

  // A pane shown as a modal dialog (the directory tree on a phone): everything else in the layout, MudBlazor's popovers
  // and snackbars, and anything marked data-ship-modal-outside (the skip link) are inert, and Tab goes round inside the
  // pane, so the keyboard and screen readers stay there. Escape asks the owner (a .NET object with CloseFromScript) to
  // close it, and so does the window becoming wide enough to show the pane beside the page. close() gives focus back to
  // the button that opened it.
  modal: {
    current: null,

    open: (pane, owner, openerId, wideQuery) => {
      window.ship.modal.close(false);
      const state = { pane, owner, opener: document.activeElement, openerId, inert: [] };
      const boundary = pane.closest('.mud-layout') || document.body;
      for (let node = pane; node && node !== boundary; node = node.parentElement) {
        for (const sibling of node.parentElement.children) {
          if (sibling !== node && !sibling.inert && !sibling.hasAttribute('data-ship-modal-keep')) {
            sibling.inert = true;
            state.inert.push(sibling);
          }
        }
      }

      // Outside the layout too: things marked for it (the skip link), and MudBlazor's popovers and snackbars.
      document.querySelectorAll('[data-ship-modal-outside], .mud-popover-provider, #mud-snackbar-container').forEach((element) => {
        if (!element.inert) {
          element.inert = true;
          state.inert.push(element);
        }
      });

      const askToClose = () => owner.invokeMethodAsync('CloseFromScript');
      // Tab from the last control goes round to the first, and Shift+Tab from the first to the last.
      const focusable = () => [...pane.querySelectorAll('button:not([disabled]), a[href], input:not([disabled]), [tabindex]:not([tabindex="-1"])')]
        .filter((element) => !element.closest('[inert]') && element.getClientRects().length > 0);
      state.onKey = (event) => {
        if (event.key === 'Escape') {
          event.preventDefault();
          askToClose();
        } else if (event.key === 'Tab') {
          const items = focusable();
          if (items.length === 0) {
            return;
          }

          const [first, last] = [items[0], items[items.length - 1]];
          const outside = !pane.contains(document.activeElement);
          if (event.shiftKey && (outside || document.activeElement === first)) {
            event.preventDefault();
            last.focus();
          } else if (!event.shiftKey && (outside || document.activeElement === last)) {
            event.preventDefault();
            first.focus();
          }
        }
      };
      document.addEventListener('keydown', state.onKey, true);
      if (wideQuery) {
        state.wide = window.matchMedia(wideQuery);
        state.onWide = (event) => {
          if (event.matches) {
            askToClose();
          }
        };
        state.wide.addEventListener('change', state.onWide);
      }

      window.ship.modal.current = state;
      const first = pane.querySelector('button:not([disabled]), a[href], input:not([disabled]), [tabindex]:not([tabindex="-1"])');
      (first || pane).focus();
    },

    close: (returnFocus) => {
      const state = window.ship.modal.current;
      if (!state) {
        return;
      }

      window.ship.modal.current = null;
      state.inert.forEach((element) => { element.inert = false; });
      document.removeEventListener('keydown', state.onKey, true);
      if (state.wide) {
        state.wide.removeEventListener('change', state.onWide);
      }

      // The button that opens it, when it's still there; otherwise whatever had focus before (a tap doesn't always focus
      // a button, so that could be the search box, and focusing it would bring up a phone's keyboard).
      if (returnFocus) {
        const button = state.openerId && document.getElementById(state.openerId);
        const opener = button && button.isConnected
          ? button
          : (state.opener && state.opener.isConnected && state.opener !== document.body ? state.opener : null);
        if (opener) {
          opener.focus();
        }
      }
    },
  },

  // Keeps the keys a grid's cells use (arrows, Space, Home, End) from scrolling the page, and lets a finger drag across
  // cells: touch pointers are captured by the first cell they touch unless released. Only keys pressed on a cell are kept:
  // the day and hour header buttons still need Space (and the rest) to work as buttons.
  gridKeys: (element) => {
    element.addEventListener('keydown', (event) => {
      if (['ArrowUp', 'ArrowDown', 'ArrowLeft', 'ArrowRight', ' ', 'Home', 'End'].includes(event.key) &&
          event.target && event.target.closest && event.target.closest('[role="gridcell"]')) {
        event.preventDefault();
      }
    });
    element.addEventListener('pointerdown', (event) => {
      if (event.target.hasPointerCapture && event.target.hasPointerCapture(event.pointerId)) {
        event.target.releasePointerCapture(event.pointerId);
      }
    });
  },
};

// The command palette (CommandPalette.razor). Ctrl+K, or Cmd+K on a Mac, opens it from anywhere on the page, except while
// a dialog or another modal pane is open; inside it the arrow keys and Enter move through and pick the results instead of
// moving the text cursor, and the highlighted result stays in view.
window.ship.palette = {
  listen: (owner) => {
    const onKey = (event) => {
      if ((event.key === 'k' || event.key === 'K') && (event.ctrlKey || event.metaKey) && !event.altKey && !event.shiftKey) {
        // Docked with the shortcuts capability, dock-ship.js hands the key to the host first and stops it reaching here.
        if (window.ship.modal.current || document.querySelector('.mud-dialog-container')) {
          return;
        }

        event.preventDefault();
        owner.invokeMethodAsync('OpenFromShortcut');
      }
    };
    document.addEventListener('keydown', onKey);
    return { stop: () => document.removeEventListener('keydown', onKey) };
  },

  keys: (input) => {
    input.addEventListener('keydown', (event) => {
      if (event.key === 'ArrowDown' || event.key === 'ArrowUp' || event.key === 'Enter') {
        event.preventDefault();
      }
    });
  },

  reveal: (id) => {
    const option = document.getElementById(id);
    if (option) {
      option.scrollIntoView({ block: 'nearest' });
    }
  },
};

// SHIP as an installable app. The service worker (/sw.js) only keeps the static shell; a newer one installed during an
// earlier visit is told to take over on this page load. Browsers that can install SHIP say so with beforeinstallprompt,
// which is kept for the "Install" item in the account menu and the wide app bar's Install button.
let installPrompt = null;
const installWatchers = new Set();
const setInstallPrompt = (prompt) => {
  installPrompt = prompt;
  installWatchers.forEach((watcher) => {
    Promise.resolve(watcher.invokeMethodAsync('InstallChanged', prompt !== null)).catch(() => {});
  });
};
window.ship.pwa = {
  canInstall: () => installPrompt !== null,

  // Tells a component (with an InstallChanged(bool) method) whenever installing becomes possible or stops being so; the
  // browser may say so well after the page loaded. Returns { stop } to remove it when the component goes.
  watch: (watcher) => {
    installWatchers.add(watcher);
    return { stop: () => installWatchers.delete(watcher) };
  },

  install: async () => {
    const prompt = installPrompt;
    if (!prompt) {
      return false;
    }

    setInstallPrompt(null);
    await prompt.prompt();
    const choice = await prompt.userChoice;
    return !!choice && choice.outcome === 'accepted';
  },

  register: (worker) => worker.register('/sw.js', { scope: '/', updateViaCache: 'none' })
    .then((registration) => {
      if (registration.waiting) {
        registration.waiting.postMessage('ship-activate');
      }
    })
    .catch(() => {
      // Pages work the same without it.
    }),
};
window.addEventListener('beforeinstallprompt', (event) => {
  event.preventDefault();
  setInstallPrompt(event);
});
window.addEventListener('appinstalled', () => {
  setInstallPrompt(null);
});
if (typeof navigator !== 'undefined' && navigator.serviceWorker && window.isSecureContext) {
  const registerWorker = () => window.ship.pwa.register(navigator.serviceWorker);
  if (document.readyState === 'complete') {
    registerWorker();
  } else {
    window.addEventListener('load', registerWorker);
  }
}

// Copy and print buttons that work on every page, the static sign-in pages included (no live connection there):
// <button data-ship-copy="id"> copies that element's text (a list one item a line; data-ship-copy-compact on the element
// drops the spaces), and <button data-ship-print> prints the page (print CSS keeps only .ship-print-area when there is one).
// The button's [data-ship-copy-label] (or the button) says "Copied" for a moment, and screen readers hear it.
const announce = (text) => {
  let status = document.getElementById('ship-copy-status');
  if (!status) {
    status = document.createElement('div');
    status.id = 'ship-copy-status';
    status.className = 'ship-sr-only';
    status.setAttribute('role', 'status');
    document.body.appendChild(status);
  }

  status.textContent = '';
  setTimeout(() => { status.textContent = text; }, 50);
};
const flash = (element, text) => {
  if (element.dataset.shipLabel === undefined) {
    element.dataset.shipLabel = element.textContent;
  }

  element.textContent = text;
  clearTimeout(element.shipFlash);
  element.shipFlash = setTimeout(() => { element.textContent = element.dataset.shipLabel; }, 2000);
};
const copyableText = (source) => {
  const items = source.querySelectorAll('li');
  const text = items.length ? Array.from(items, (item) => item.textContent.trim()).join('\n') : source.textContent.trim();
  return source.hasAttribute('data-ship-copy-compact') ? text.replace(/\s+/g, '') : text;
};
document.addEventListener('click', async (event) => {
  const button = event.target instanceof Element ? event.target.closest('[data-ship-copy], [data-ship-print]') : null;
  if (!button) {
    return;
  }

  if (button.hasAttribute('data-ship-print')) {
    window.print();
    return;
  }

  const source = document.getElementById(button.dataset.shipCopy);
  if (!source) {
    return;
  }

  const label = button.querySelector('[data-ship-copy-label]') || button;
  try {
    await navigator.clipboard.writeText(copyableText(source));
    flash(label, 'Copied');
    announce('Copied.');
  } catch {
    flash(label, "Couldn't copy");
    announce("Copying didn't work here. Select the text and copy it yourself.");
  }
});

// <button data-ship-reveal="id"> shows or hides what is typed in that password field, on the static sign-in pages too.
document.addEventListener('click', (event) => {
  const button = event.target instanceof Element ? event.target.closest('[data-ship-reveal]') : null;
  const input = button ? document.getElementById(button.dataset.shipReveal) : null;
  if (!input) {
    return;
  }

  const show = input.type === 'password';
  input.type = show ? 'text' : 'password';
  button.textContent = show ? 'Hide' : 'Show';
  button.setAttribute('aria-pressed', String(show));
});

// A page marked data-ship-keep-page shows something only once (new recovery codes): the browser asks before it is left,
// except by submitting its own form. A hidden password field goes back to hidden when its form is sent.
let keepPageReleased = false;
document.addEventListener('submit', (event) => {
  keepPageReleased = true;
  event.target.querySelectorAll?.('[data-ship-reveal]').forEach((button) => {
    const input = document.getElementById(button.dataset.shipReveal);
    if (input && input.type === 'text') {
      button.click();
    }
  });
});
window.addEventListener('beforeunload', (event) => {
  if (!keepPageReleased && document.querySelector('[data-ship-keep-page]')) {
    event.preventDefault();
    event.returnValue = '';
  }
});

// Links marked data-ship-replace (a page's sections, as ?tab= addresses) replace the history entry on a plain click, so Back
// still leaves the page; a click with Ctrl, Cmd, Shift or Alt, or another button, keeps the browser's own behavior. This
// runs while the click travels down, before Blazor's own link handling, which leaves prevented clicks alone.
document.addEventListener('click', (event) => {
  const link = event.target instanceof Element ? event.target.closest('a[data-ship-replace][href]') : null;
  if (!link || event.button !== 0 || event.ctrlKey || event.metaKey || event.shiftKey || event.altKey || !window.Blazor) {
    return;
  }

  event.preventDefault();
  window.Blazor.navigateTo(link.getAttribute('href'), { replaceHistoryEntry: true });
}, true);

// People photos sit on top of the person's initials. When someone has no photo (or it can't be read), the image is hidden
// so the initials show. Error events don't bubble, so this listens while they travel down instead.
document.addEventListener('error', (event) => {
  if (event.target instanceof HTMLImageElement && event.target.hasAttribute('data-ship-photo')) {
    event.target.hidden = true;
  }
}, true);

// Images that already failed before this script ran.
const hideMissingPhotos = () => document.querySelectorAll('img[data-ship-photo]').forEach((img) => {
  if (img.complete && img.naturalWidth === 0) {
    img.hidden = true;
  }
});
if (document.readyState === 'loading') {
  document.addEventListener('DOMContentLoaded', hideMissingPhotos);
} else {
  hideMissingPhotos();
}
// A revealed secret (a LAPS password, a BitLocker recovery key) is marked with data-ship-secret-for (milliseconds) and
// data-ship-secret-mask. The server drops it after that time, but only while the page is still connected to it, so the
// browser removes it from the page too: after that time, and at once when the page is hidden or left. The element's
// content is replaced by the mask; the server renders a new element for the next secret it shows.
const hideSecret = (element) => {
  if (element.dataset.shipSecretGone) {
    return;
  }

  element.dataset.shipSecretGone = 'true';
  element.replaceChildren(document.createTextNode(element.dataset.shipSecretMask || ''));
  element.classList.add('masked');
};
const timeSecret = (element) => {
  if (element.dataset.shipSecretTimed) {
    return;
  }

  element.dataset.shipSecretTimed = 'true';
  // A secret that arrives while the page is hidden (the tab was switched while it loaded) is masked at once.
  if (document.visibilityState === 'hidden') {
    hideSecret(element);
    return;
  }

  setTimeout(() => hideSecret(element), Number(element.dataset.shipSecretFor) || 30000);
};
const timeSecretsIn = (root) => {
  if (root.matches && root.matches('[data-ship-secret-for]')) {
    timeSecret(root);
  }

  if (root.querySelectorAll) {
    root.querySelectorAll('[data-ship-secret-for]').forEach(timeSecret);
  }
};
const hideAllSecrets = () => document.querySelectorAll('[data-ship-secret-for]').forEach(hideSecret);
new MutationObserver((changes) => changes.forEach((change) => change.addedNodes.forEach((node) => {
  if (node.nodeType === 1) {
    timeSecretsIn(node);
  }
}))).observe(document.documentElement, { childList: true, subtree: true });
timeSecretsIn(document);
document.addEventListener('visibilitychange', () => {
  if (document.visibilityState === 'hidden') {
    hideAllSecrets();
  }
});
window.addEventListener('pagehide', hideAllSecrets);

// The bot check (BotCheckService on the server): a Web Worker finds the counter, so the page stays responsive. Progress is
// the chance of having found it by now, which is all anyone can know in advance.
const solveBotCheck = (workerUrl, nonceHex, difficulty, onProgress) => {
  let worker;
  let fail;
  const done = new Promise((resolve, reject) => {
    fail = reject;
    const nonce = [];
    for (let i = 0; i < 32; i += 2) {
      nonce.push(parseInt(nonceHex.substring(i, i + 2), 16));
    }

    worker = new Worker(workerUrl);
    const expected = Math.pow(2, difficulty);
    let shown = 0;
    worker.onmessage = (event) => {
      const data = event.data || {};
      if (typeof data.progress === 'number') {
        const now = Date.now();
        if (now - shown >= 200) {
          shown = now;
          onProgress(Math.min(95, Math.round((1 - Math.exp(-data.progress / expected)) * 100)));
        }

        return;
      }

      worker.terminate();
      if (typeof data.counter === 'string') {
        resolve(data.counter);
      } else {
        reject(new Error('The bot check could not be solved.'));
      }
    };
    worker.onerror = () => {
      worker.terminate();
      reject(new Error('The bot check could not run.'));
    };
    worker.postMessage({ nonce, difficulty });
  });
  return { done, stop: () => { worker?.terminate(); fail(new Error('Stopped.')); } };
};

const botCheckRuns = new Map();
// When the last enhanced navigation's request started (Blazor fires this just before it fetches the page), by this
// browser's clock; 0 while the page shown is the document's own. The navigation timing only ever describes the document.
let enhancedRequestStart = 0;
window.Blazor?.addEventListener?.('enhancednavigationstart', () => {
  enhancedRequestStart = Date.now();
});
window.ship.botCheck = {
  // For the Blazor forms: resolves with the counter; reports progress (0 to 100) through the component's Progress method.
  solve: async (id, workerUrl, nonceHex, difficulty, component) => {
    const run = solveBotCheck(workerUrl, nonceHex, difficulty, (percent) => {
      component.invokeMethodAsync('Progress', percent).catch(() => {});
    });
    botCheckRuns.set(id, run);
    try {
      return await run.done;
    } finally {
      botCheckRuns.delete(id);
    }
  },
  cancel: (id) => botCheckRuns.get(id)?.stop(),
};

// For the plain sign-in form: solves the challenge the page carries as soon as it loads, fills in the answer, and holds
// a submit back until it's ready. A challenge about to expire is swapped for a fresh one first.
const runFormBotCheck = (answer) => {
  if (answer.dataset.shipBotCheckStarted) {
    return;
  }

  answer.dataset.shipBotCheckStarted = 'true';
  const form = answer.form;
  const challenge = form.querySelector('input[name="botCheck"]');
  const status = form.querySelector('[data-ship-bot-check-status]');
  const text = status.querySelector('[data-ship-bot-check-text]');
  const bar = status.querySelector('progress');
  const button = form.querySelector('button[type="submit"]');
  // When the challenge runs out by this browser's clock: the server says how long it has left, not when that is, since
  // the two clocks can be minutes apart. It's counted from when the page was asked for (that's when it was made): the
  // request of the last enhanced navigation when Blazor swapped the page in, else the document's own. Without that time,
  // the page's challenge counts as run out and a fresh one is fetched first.
  const navigation = window.performance?.getEntriesByType?.('navigation')?.[0];
  const requested = enhancedRequestStart > 0
    ? enhancedRequestStart
    : navigation && window.performance.timeOrigin > 0 ? window.performance.timeOrigin + navigation.requestStart : 0;
  let deadline = requested > 0 ? requested + Number(answer.dataset.validFor) : 0;
  let running = null;
  let submitting = false;
  let solved = false;

  const show = (message, failed) => {
    text.textContent = message;
    status.classList.toggle('ship-bot-check-failed', failed);
  };
  const run = async () => {
    solved = false;
    answer.value = '';
    show('Checking your browser…', false);
    bar.hidden = false;
    bar.value = 0;
    try {
      // A held submit only goes once the answer's challenge still has time left: a tab suspended while solving can wake
      // up after it ran out, and the server would refuse it, so that one gets a fresh challenge and is solved again.
      for (let tries = 0; ; tries++) {
        if (Date.now() > deadline - 30000) {
          const asked = Date.now();
          const response = await fetch(answer.dataset.refresh, { credentials: 'same-origin', cache: 'no-store' });
          if (!response.ok) {
            throw new Error('No new challenge.');
          }

          const fresh = await response.json();
          challenge.value = fresh.token;
          answer.dataset.shipBotCheck = fresh.nonce;
          answer.dataset.difficulty = String(fresh.difficulty);
          deadline = asked + Number(fresh.validFor);
        }

        const counter = await solveBotCheck(answer.dataset.worker, answer.dataset.shipBotCheck, Number(answer.dataset.difficulty), (percent) => {
          bar.value = percent;
        }).done;
        if (!submitting || Date.now() < deadline - 5000) {
          answer.value = counter;
          break;
        }

        if (tries >= 2) {
          throw new Error('The challenge keeps running out.');
        }

        bar.value = 0;
      }

      solved = true;
      bar.value = 100;
      bar.hidden = true;
      show('Your browser is checked.', false);
      if (submitting) {
        form.submit();
      }
    } catch {
      submitting = false;
      bar.hidden = true;
      if (button) {
        button.disabled = false;
      }

      show("Your browser couldn't finish a short check. Reload the page and try again.", true);
    } finally {
      running = null;
    }
  };

  form.addEventListener('submit', (event) => {
    if (solved && Date.now() < deadline - 5000) {
      return;
    }

    event.preventDefault();
    submitting = true;
    if (button) {
      button.disabled = true;
    }

    running = running || run();
  });
  status.hidden = false;
  running = run();
};
const startFormBotChecks = () => document.querySelectorAll('input[data-ship-bot-check]').forEach(runFormBotCheck);
if (document.readyState === 'loading') {
  document.addEventListener('DOMContentLoaded', startFormBotChecks);
} else {
  startFormBotChecks();
}

// Pages Blazor swaps in without a full load (enhanced navigation) don't run this file again.
window.Blazor?.addEventListener?.('enhancedload', startFormBotChecks);

// Without a choice of their own people get what their device asks for: note it for the next page the server renders.
if (typeof window.matchMedia === 'function') {
  const darkQuery = window.matchMedia('(prefers-color-scheme: dark)');
  const noteDeviceTheme = () => {
    const mode = darkQuery.matches ? 'dark' : 'light';
    if (!document.cookie.split('; ').includes(`ship-theme-system=${mode}`)) {
      themeCookie('ship-theme-system', mode);
    }
  };
  noteDeviceTheme();
  if (typeof darkQuery.addEventListener === 'function') {
    darkQuery.addEventListener('change', noteDeviceTheme);
  }
}

// "Skip to main content" moves keyboard focus to the page's main area (following the link alone only scrolls there).
// It runs before Blazor's own link handling, which would otherwise treat the link as a navigation.
window.addEventListener('click', (event) => {
  const link = event.target && event.target.closest ? event.target.closest('a.ship-skip') : null;
  const main = link ? document.getElementById('main') : null;
  if (main) {
    event.preventDefault();
    event.stopPropagation();
    main.focus();
    main.scrollIntoView();
  }
}, true);

// The pairing page's "SHIP will let it" lines: each shows only while every box it needs (data-ship-requires, the server's
// rule) is ticked, so the list stays what Allow grants.
document.addEventListener('change', (event) => {
  const box = event.target;
  if (box && box.type === 'checkbox' && box.closest && box.closest('.ship-connect-form')) {
    const ticked = (id) => {
      const needed = document.getElementById(id);
      return !!needed && needed.checked;
    };
    const allTicked = (ids) => ids.split(' ').filter((id) => id).every(ticked);
    document.querySelectorAll('.ship-connect-summary [data-ship-requires]').forEach((line) => {
      // data-ship-requires-any: groups split by "|", at least one wholly ticked (a surface the answer would keep). Empty: none.
      const any = line.getAttribute('data-ship-requires-any');
      line.hidden = !allTicked(line.getAttribute('data-ship-requires')) ||
        (any !== null && !any.split('|').some((group) => group.trim() && allTicked(group.trim())));
    });
  }
});

// The pairing page's "SHIP's tab" field: a hash link copied from the portal's address bar becomes the tab's path, and
// anything else that won't do is explained under the field instead of in the browser's own bubble. The server does the same.
(() => {
  const field = (event) => (event.target && event.target.id === 'ship-tab' ? event.target : null);
  const showProblem = (input, shown) => {
    const problem = document.getElementById('ship-tab-error');
    if (problem) {
      problem.hidden = !shown;
    }
    if (shown) {
      input.setAttribute('aria-invalid', 'true');
      input.setAttribute('aria-describedby', 'ship-tab-hint ship-tab-error');
    } else {
      input.removeAttribute('aria-invalid');
      input.setAttribute('aria-describedby', 'ship-tab-hint');
    }
  };
  document.addEventListener('change', (event) => {
    const input = field(event);
    if (input) {
      input.value = input.value.trim().replace(/^(?:\/tab\/#|\/#|#)(?=.)/, '/tab/');
      showProblem(input, !input.checkValidity());
    }
  });
  document.addEventListener('input', (event) => {
    const input = field(event);
    if (input) {
      showProblem(input, false);
    }
  });
  // "invalid" doesn't bubble, so it's caught on the way down. The field may sit in the closed "Change what it may do".
  document.addEventListener('invalid', (event) => {
    const input = field(event);
    if (input) {
      event.preventDefault();
      showProblem(input, true);
      const more = input.closest('details');
      if (more && !more.open) {
        more.open = true;
      }
      input.focus();
    }
  }, true);
})();
