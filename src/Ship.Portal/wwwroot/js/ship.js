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
