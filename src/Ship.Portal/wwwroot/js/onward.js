// SHIP's "ask again" page after Microsoft in a card's own frame (EntraSignInEndpoints): goes on to the address the page
// names, keeping this address's #fragment, which a meta refresh would drop (the card's section, such as #authenticator).
// Only ever an address on SHIP itself.
(() => {
  const target = document.documentElement.dataset.shipOnward;
  if (target && target.startsWith('/') && !target.startsWith('//') && !target.includes('\\')) {
    location.replace(target + location.hash);
  }
})();
