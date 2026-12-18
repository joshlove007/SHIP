window.ship = {
  copyText: (text) => navigator.clipboard.writeText(text),

  // Posts the file chosen in a file input as a form upload, so images never travel over the Blazor connection.
  // Returns { ok, status, message } for the page to act on.
  uploadFile: async (input, url, tokenField, token, field) => {
    const file = input.files && input.files[0];
    input.value = '';
    if (!file) {
      return { ok: false, status: 0, message: null };
    }

    const form = new FormData();
    form.append(tokenField, token);
    form.append(field, file, file.name);
    try {
      const response = await fetch(url, { method: 'POST', body: form, credentials: 'same-origin', headers: { Accept: 'application/json' } });
      let message = null;
      try {
        message = (await response.json()).message || null;
      } catch {
        // Not JSON (for example a proxy error page).
      }

      return { ok: response.ok, status: response.status, message };
    } catch {
      return { ok: false, status: 0, message: "The upload didn't reach SHIP. Check your connection and try again." };
    }
  },

  // Opens a (visually hidden) file input's picker from a real button, so it works from the keyboard too.
  openFilePicker: (input) => input.click(),
};
