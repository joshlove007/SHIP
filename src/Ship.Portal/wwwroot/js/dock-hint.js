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
})();
