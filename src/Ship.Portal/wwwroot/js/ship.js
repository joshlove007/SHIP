window.ship = {
  copyText: (text) => navigator.clipboard.writeText(text),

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

  // Downloads a file from this site without leaving the page: a link with the download attribute, clicked and removed.
  // If the answer is an error instead of a file, the browser reports a failed download and the page stays as it is.
  download: (url) => {
    const link = document.createElement('a');
    link.href = url;
    link.download = '';
    link.hidden = true;
    document.body.appendChild(link);
    link.click();
    link.remove();
  },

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
