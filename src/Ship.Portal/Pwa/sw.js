'use strict';

// SHIP's service worker (served at /sw.js by PwaEndpoints). It only makes the static shell load faster (the fingerprinted
// styles, scripts, fonts and icons) and shows a short "SHIP needs a connection" page when a page can't be reached. It never stores pages,
// API answers, the Blazor connection or anything that depends on who is signed in: those go to the network exactly as
// if the worker weren't there (WebSockets never pass through a service worker at all).
//
// The portal fills in VERSION, so each release gets a cache of its own. A new release's worker installs in the
// background and waits; the next page load asks it to take over (ship.js), and it then drops the older caches.

const VERSION = '__SHIP_VERSION__';
const CACHE_PREFIX = 'ship-shell-';
const CACHE = CACHE_PREFIX + VERSION;
const OFFLINE_PAGE = '/offline.html';
// The offline page and what it shows: the icon and the font (fonts/InterVariable.woff2, not fingerprinted, so only kept here).
const PRECACHE = [OFFLINE_PAGE, '/icons/ship-192.png', '/fonts/InterVariable.woff2'];
const MAX_ENTRIES = 120;

// Only these folders (and single files at the root, such as app.css or ship-logo.svg) hold the static shell.
const SHELL_FOLDERS = ['/_content/', '/_framework/', '/js/', '/icons/', '/fonts/'];
const SHELL_TYPES = /\.(css|js|mjs|woff2?|ttf|otf|png|svg|ico|webp)$/;
// Never, whatever the name looks like: the Blazor connection and any API.
const NEVER = ['/_blazor', '/api'];

// Requests the worker never answers at all, not even with the offline page: another site, the Blazor connection, any API,
// and anything with a query string or credentials in the address. The browser handles them exactly as without the worker.
const isLeftToBrowser = (url) => {
  if (url.origin !== self.location.origin || url.search !== '' || url.username !== '' || url.password !== '') {
    return true;
  }

  // ASP.NET Core routes ignore case, so the rules do too.
  const path = url.pathname.toLowerCase();
  return NEVER.some((prefix) => path === prefix || path.startsWith(prefix + '/'));
};

const isShellAsset = (url) => {
  if (isLeftToBrowser(url)) {
    return false;
  }

  const path = url.pathname.toLowerCase();
  if (path === '/sw.js' || !SHELL_TYPES.test(path)) {
    return false;
  }

  return SHELL_FOLDERS.some((folder) => path.startsWith(folder)) || /^\/[^/]+$/.test(path);
};

// Whether a failed page load may get the offline page. Not a page loading in a frame (a home portal's tab): the browser
// loads that itself, so the server still sees it asked for as a frame (Sec-Fetch-Dest: iframe), which a fetch from here
// wouldn't say, and renders it without SHIP's top bar.
const isOfflinePage = (request) => {
  if (!request || request.mode !== 'navigate' || request.method !== 'GET' || request.destination !== 'document') {
    return false;
  }

  try {
    return !isLeftToBrowser(new URL(request.url));
  } catch {
    return false;
  }
};

// Whether a request may be answered from (and stored in) the shell cache.
const shouldCache = (request) => {
  if (!request || request.method !== 'GET' || request.mode === 'navigate' || request.destination === 'document' ||
      request.destination === 'iframe' || (request.headers && request.headers.has('range'))) {
    return false;
  }

  let url;
  try {
    url = new URL(request.url);
  } catch {
    return false;
  }

  return isShellAsset(url);
};

// Whether an answer is fit to keep: a complete, same-origin file that isn't a page and that the server says never changes at
// that address (the fingerprinted files, served as immutable). Files that may change in place (no-cache) aren't kept, so a
// release never meets an older copy of them.
const shouldStore = (response) => {
  if (!response || response.status !== 200 || response.type !== 'basic' || response.redirected) {
    return false;
  }

  const cacheControl = (response.headers.get('cache-control') || '').toLowerCase();
  const type = (response.headers.get('content-type') || '').toLowerCase();
  return cacheControl.includes('immutable') && !cacheControl.includes('no-store') && !cacheControl.includes('no-cache') &&
    !cacheControl.includes('private') && !type.startsWith('text/html');
};

// Drops the oldest stored files past the limit. The precached files (the offline page, its icon and font) are the oldest of all,
// but they're never dropped: an offline page load still needs them.
const trim = async (cache) => {
  const keys = (await cache.keys()).filter((key) => !PRECACHE.includes(new URL(key.url).pathname));
  for (let i = 0; i < keys.length - (MAX_ENTRIES - PRECACHE.length); i++) {
    await cache.delete(keys[i]);
  }
};

// The cached copy when there is one (it can't have changed); otherwise the network, keeping what may be kept.
const fromShell = async (event) => {
  const cache = await caches.open(CACHE);
  const cached = await cache.match(event.request);
  if (cached) {
    return cached;
  }

  const response = await fetch(event.request);
  if (shouldStore(response)) {
    event.waitUntil(cache.put(event.request, response.clone()).then(() => trim(cache)));
  }

  return response;
};

// Pages always come from the network and are never stored; only when there's no network at all does the offline page show.
const pageOrOffline = async (event) => {
  try {
    return await fetch(event.request);
  } catch {
    const offline = await (await caches.open(CACHE)).match(OFFLINE_PAGE);
    return offline || Response.error();
  }
};

self.addEventListener('install', (event) => {
  event.waitUntil(caches.open(CACHE).then((cache) => cache.addAll(PRECACHE)));
});

self.addEventListener('activate', (event) => {
  event.waitUntil((async () => {
    // Navigation preload sends every page load to the server even when this worker then leaves the load to the browser,
    // which fetches it again: one-time addresses (the Microsoft sign-in callback, set-password and "Wasn't me" links)
    // would be used twice. Earlier versions turned it on, so turn it off first, before anything that could fail.
    if (self.registration && self.registration.navigationPreload) {
      await self.registration.navigationPreload.disable();
    }

    const names = await caches.keys();
    await Promise.all(names.filter((name) => name.startsWith(CACHE_PREFIX) && name !== CACHE).map((name) => caches.delete(name)));
  })());
});

// A page loaded while this version was waiting asks it to take over (see ship.js).
self.addEventListener('message', (event) => {
  if (event.data === 'ship-activate') {
    self.skipWaiting();
  }
});

self.addEventListener('fetch', (event) => {
  const request = event.request;
  if (shouldCache(request)) {
    event.respondWith(fromShell(event));
  } else if (isOfflinePage(request)) {
    event.respondWith(pageOrOffline(event));
  }

  // Anything else (the Blazor connection, API calls, addresses with a query string, downloads, form posts) isn't touched: the browser fetches it itself.
});

self.shipWorker = { VERSION, CACHE, OFFLINE_PAGE, MAX_ENTRIES, shouldCache, shouldStore, isOfflinePage };
