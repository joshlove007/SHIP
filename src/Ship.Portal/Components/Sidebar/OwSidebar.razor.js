// Closes the phone drawer (a popover) after moving to another page.
export function close(id) {
  const drawer = document.getElementById(id);
  if (drawer?.matches(':popover-open')) {
    drawer.hidePopover();
  }
}
