// The Dock frame-name hint (protocol §3): a host names SHIP's frame "dock-v1", so a host will likely answer the handshake.
// It only keeps SHIP's own section row hidden for up to 1.5 s, before the first paint; it grants nothing. Synchronous,
// same-origin and in <head>, after dock-protocol.js.
(() => {
  const root = document.documentElement;
  const dock = window.shipDockProtocol;
  if (dock && root.dataset.shipEmbed === 'framed' && window.name === dock.frameName) {
    root.dataset.shipDockPending = '1';
    setTimeout(() => {
      delete root.dataset.shipDockPending;
    }, dock.noWelcomeMs);
  }

  // A surface's height from the first paint (SH-16): what it settled at last time in this browser (dock-ship.js keeps it,
  // a number per surface and nothing else), so the card's box doesn't grow step by step while it loads.
  const surfaceName = root.dataset.shipSurface;
  if (root.dataset.shipEmbed === 'framed' && dock && surfaceName && dock.surfaceHeight) {
    try {
      const kept = Number.parseInt(window.localStorage.getItem(dock.surfaceHeight.key + surfaceName) || '', 10);
      if (kept >= dock.surfaceHeight.min && kept <= dock.surfaceHeight.max) {
        root.style.setProperty('--ship-surface-reserve', `${kept}px`);
      }
    } catch {
      // No storage in this frame: the stylesheet's first guess stays.
    }
  }

  // With a portal allowed the account and password pages, a page that offers SHIP's own window instead (a password page's
  // button, a "This page opens in its own window" note) stays hidden while frame.js finds out whether this frame is in that
  // portal, and then loads the page itself: at most 2.5 s, and frame.js shows it at once when the portal isn't allowed.
  const listed = (value) => {
    try {
      const list = JSON.parse(value || '[]');
      return Array.isArray(list) && list.length > 0;
    } catch {
      return false;
    }
  };
  if (root.dataset.shipEmbed === 'framed' && (listed(root.dataset.shipAccountOrigins) || listed(root.dataset.shipAccountConsoleOrigins))) {
    root.dataset.shipFrameDeciding = '1';
    setTimeout(() => {
      delete root.dataset.shipFrameDeciding;
    }, 2500);
  }
})();
