// A minimal Dock transport (protocol §6 and §9), until HomePort's dock.js can be vendored in its place: who may talk to
// the page, how much, and what a well-formed message, text and path are. It knows the envelope but no message's meaning;
// dock-ship.js does that, with the names from dock-protocol.js.
// - A message counts only when it comes from window.parent, from one of the paired host origins ("null" never), and,
//   once a host welcomed the page, from that one origin only.
// - It must be a plain object of at most 16 KiB serialized, with an integer "dock" version SHIP speaks (the negotiated
//   one after welcome) and a string type starting with "dock:". Anything else is dropped silently.
// - Sending goes to an exact origin, never '*', within 20 messages a second (bursts of 40).
(() => {
  const dock = window.shipDockProtocol;
  if (!dock) {
    return;
  }

  // §6 text: no C0 or C1 controls, bidi overrides and isolates, or zero-width characters; whitespace collapsed and trimmed;
  // cut to max. Null when nothing is left (the item is then dropped).
  const cleanText = (value, max) => {
    if (typeof value !== 'string') {
      return null;
    }

    const text = value
      .replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f-\u009f\u202a-\u202e\u2066-\u2069\u200b-\u200f\ufeff]/g, '')
      .replace(/\s+/g, ' ')
      .trim();
    if (!text) {
      return null;
    }

    return text.length > max ? `${text.slice(0, max - 1)}…` : text;
  };

  const isToken = (value) => typeof value === 'string' && dock.token.test(value);
  const isRequestId = (value) => typeof value === 'string' && dock.requestId.test(value);

  // §9: the resolved pathname and query of a path on this origin, or null.
  const checkPath = (path) => {
    if (typeof path !== 'string' || path.length < 1 || path.length > dock.limits.path || path[0] !== '/' || path[1] === '/' ||
        path[1] === '\\' || /[\u0000-\u0020\u007f\\]/.test(path)) {
      return null;
    }

    try {
      const url = new URL(path, location.origin);
      // After dot segments collapse (/a/..//x.example), a path starting with // would be another host to the next parser.
      return url.origin === location.origin && !url.pathname.startsWith('//') ? `${url.pathname}${url.search}` : null;
    } catch {
      return null;
    }
  };

  // At most `count` within any `ms` milliseconds.
  const limiter = (count, ms, now = () => Date.now()) => {
    const times = [];
    return () => {
      const at = now();
      while (times.length && at - times[0] >= ms) {
        times.shift();
      }

      if (times.length >= count) {
        return false;
      }

      times.push(at);
      return true;
    };
  };

  // A token bucket: `perSecond` on average, `burst` at once.
  const bucket = (perSecond, burst, now = () => Date.now()) => {
    let tokens = burst;
    let last = now();
    return () => {
      const at = now();
      tokens = Math.min(burst, tokens + ((at - last) / 1000) * perSecond);
      last = at;
      if (tokens < 1) {
        return false;
      }

      tokens -= 1;
      return true;
    };
  };

  const isPlainMessage = (data) => {
    if (!data || typeof data !== 'object' || Array.isArray(data)) {
      return false;
    }

    try {
      const text = JSON.stringify(data);
      // The limit is in UTF-8 bytes (§6), not UTF-16 code units.
      return typeof text === 'string' && text.length <= dock.limits.message && new TextEncoder().encode(text).length <= dock.limits.message;
    } catch {
      return false;
    }
  };

  // Listens to window.parent for messages from `origins`; `receive(data, origin)` gets the ones that pass.
  const open = ({ origins, parent, receive, now }) => {
    const allowed = new Set((Array.isArray(origins) ? origins : []).filter((origin) => typeof origin === 'string' && origin && origin !== 'null'));
    let partner = null;
    let version = null;
    const outgoing = bucket(dock.rates.outAll.perSecond, dock.rates.outAll.burst, now);
    const listener = (event) => {
      const data = event.data;
      if (event.source !== parent || !allowed.has(event.origin) || (partner !== null && event.origin !== partner) || !isPlainMessage(data) ||
          !Number.isInteger(data[dock.field]) || !dock.versions.includes(data[dock.field]) ||
          (version !== null && data[dock.field] !== version) ||
          typeof data.type !== 'string' || !data.type.startsWith(dock.prefix)) {
        return;
      }

      receive(data, event.origin);
    };
    window.addEventListener('message', listener);

    return {
      origins: () => [...allowed],
      // After welcome: only this origin and version from now on.
      pin: (origin, negotiated) => {
        if (partner === null && allowed.has(origin) && dock.versions.includes(negotiated)) {
          partner = origin;
          version = negotiated;
        }

        return partner === origin;
      },
      partner: () => partner,
      version: () => version,
      // To one exact origin: the pinned partner, or (before welcome) the one given.
      send: (message, origin) => {
        const target = partner !== null ? partner : origin;
        if (!allowed.has(target) || !isPlainMessage(message) || !outgoing()) {
          return false;
        }

        parent.postMessage(message, target);
        return true;
      },
      stop: () => window.removeEventListener('message', listener),
    };
  };

  window.shipDockTransport = Object.freeze({ open, cleanText, isToken, isRequestId, checkPath, limiter, bucket });
})();
