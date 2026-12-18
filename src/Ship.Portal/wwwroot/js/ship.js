window.ship = {
  copyText: (text) => navigator.clipboard.writeText(text),
  // Opens a (visually hidden) file input's picker from a real button, so it works from the keyboard too.
  openFilePicker: (input) => input.click(),
};
