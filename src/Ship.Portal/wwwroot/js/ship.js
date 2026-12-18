window.ship = {
  copyText: (text) => navigator.clipboard.writeText(text),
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