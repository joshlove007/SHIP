using System.Diagnostics;

namespace Ship.Tests;

/// <summary>
/// The Dock scripts (dock-protocol.js, frame.js, dock-transport.js, dock-ship.js) run in Node with a small stand-in for a
/// framed page, its parent and the browser's channels. Skipped where Node isn't installed.
/// </summary>
public class DockScriptTests
{
    // A page at https://ship.example.com in a frame of https://homepage.example.com, paired with two hosts.
    private const string Page = """
        const fs = require('fs');
        const vm = require('vm');
        const assert = require('assert');
        const dir = process.argv[2];
        let now = 0;
        let timers = [];
        const tick = (ms) => {
          const until = now + ms;
          for (;;) {
            timers.sort((a, b) => a.at - b.at);
            const next = timers[0];
            if (!next || next.at > until) { break; }
            timers.shift();
            now = next.at;
            next.run();
          }
          now = until;
        };
        const flush = () => new Promise((resolve) => setImmediate(resolve));
        const channels = [];
        class BroadcastChannel {
          constructor(name) { this.name = name; this.onmessage = null; channels.push(this); }
          postMessage(data) { channels.filter((other) => other !== this && other.name === this.name && other.onmessage).forEach((other) => other.onmessage({ data })); }
          close() { channels.splice(channels.indexOf(this), 1); }
        }

        const makePage = ({ framed = true, dataset = {}, search = '', hash = '', pathname = '/me', bar = {}, elements = {}, opener = null, top = null, session = {} }) => {
          const listeners = {};
          const docListeners = {};
          const posted = [];
          const parent = { postMessage: (data, origin) => posted.push({ data: JSON.parse(JSON.stringify(data)), origin }) };
          const storage = new Map(Object.entries(session));
          const store = { getItem: (k) => storage.has(k) ? storage.get(k) : null, setItem: (k, v) => storage.set(k, String(v)), removeItem: (k) => storage.delete(k) };
          const location = {
            origin: 'https://ship.example.com', pathname, search, hash, assigned: null, reloaded: 0,
            assign(path) { this.assigned = path; }, replace(path) { this.replaced = path; }, reload() { this.reloaded += 1; },
          };
          const barElement = { dataset: Object.assign({ shipSignedIn: 'true', shipSections: '[]', shipCurrent: '', shipBadge: 'null', shipPath: pathname }, bar) };
          const document = {
            title: 'My profile · SHIP',
            documentElement: { dataset: Object.assign(framed ? { shipEmbed: 'framed' } : {}, dataset) },
            querySelector: (selector) => selector === '[data-ship-framed-bar]' ? barElement : (elements[selector] || null),
            addEventListener: (type, handler) => { (docListeners[type] ||= []).push(handler); },
            body: { children: [], append(...nodes) { this.children.push(...nodes); } },
            createElement: (tag) => ({ tag, children: [], append(...nodes) { this.children.push(...nodes); } }),
          };
          const window = {
            name: '', closed: false, opened: [], blazor: [],
            addEventListener: (type, handler) => { (listeners[type] ||= []).push(handler); },
            removeEventListener: () => {},
            open(url, name, features) { const popup = { url, name, features }; this.opened.push(popup); return popup; },
            close() { this.closed = true; },
            sessionStorage: store,
            opener,
            Blazor: { navigateTo: (path) => window.blazor.push(path) },
          };
          window.parent = framed ? parent : window;
          window.top = top || (framed ? {} : window);
          window.self = window;
          class MutationObserver { constructor(callback) { this.callback = callback; observers.push(this); } observe() {} disconnect() {} }
          const observers = [];
          const context = {
            window, document, location, navigator: { platform: 'Win32', userAgent: 'test' }, URL, URLSearchParams, JSON, Date: { now: () => now },
            setTimeout: (run, ms) => { const timer = { at: now + (ms || 0), run }; timers.push(timer); return timer; },
            clearTimeout: (timer) => { timers = timers.filter((other) => other !== timer); },
            BroadcastChannel, MutationObserver, TextEncoder, Element: class {}, Promise, Map, Set, Number, Array, Object, Math, String, decodeURIComponent,
          };
          context.window.location = location;
          vm.createContext(context);
          for (const file of ['dock-protocol.js', 'frame.js', 'dock-transport.js', 'dock-ship.js']) {
            vm.runInContext(fs.readFileSync(`${dir}/${file}`, 'utf8'), context);
          }
          const send = (data, { origin = 'https://homepage.example.com', source = parent } = {}) =>
            (listeners.message || []).forEach((handler) => handler({ data, origin, source }));
          const changed = () => observers.forEach((observer) => observer.callback([]));
          return { window, document, location, posted, parent, send, barElement, changed, store, docListeners, listeners, context };
        };

        const hosts = JSON.stringify([
          { origin: 'https://homepage.example.com', capabilities: ['theme', 'navigate', 'sections', 'badge', 'search', 'shortcuts'] },
          { origin: 'https://other.example.com', capabilities: ['theme'] },
        ]);
        const docked = (extra = {}) => makePage(Object.assign({ dataset: { shipDockHosts: hosts, shipConsoleOrigins: '[]', shipApp: JSON.stringify({ id: 'io.github.joshlove007.ship', name: 'SHIP', version: '1.0.0' }) } }, extra));
        const welcome = (granted, extra = {}) => Object.assign({ dock: 1, type: 'dock:welcome', version: 1, host: { name: 'HomePort' }, granted }, extra);
        const ofType = (page, type) => page.posted.filter((message) => message.data.type === type);

        """;

    [Fact]
    public void Hello_goes_to_each_paired_host_at_0_500_and_1000_ms_and_stops_once_one_welcomes_the_page()
    {
        RunInNode(Page + """
            const page = docked();
            tick(0);
            let hellos = ofType(page, 'dock:hello');
            assert.deepStrictEqual(hellos.map((hello) => hello.origin), ['https://homepage.example.com', 'https://other.example.com']);
            assert.deepStrictEqual(hellos[0].data, { dock: 1, type: 'dock:hello', supportedVersions: [1],
              app: { id: 'io.github.joshlove007.ship', name: 'SHIP', version: '1.0.0' },
              capabilities: ['theme', 'navigate', 'sections', 'badge', 'search', 'shortcuts'] });
            assert.deepStrictEqual(hellos[1].data.capabilities, ['theme'], 'each host is told only what SHIP approved for it');
            tick(500);
            assert.strictEqual(ofType(page, 'dock:hello').length, 4);
            page.send(welcome(['theme', 'sections', 'navigate']));
            tick(2000);
            assert.strictEqual(ofType(page, 'dock:hello').length, 4, 'no more hellos after welcome');
            assert.ok(page.posted.every((message) => message.origin !== '*'));
            assert.strictEqual(page.document.documentElement.dataset.shipHost, '1', 'the slim row hides');
            """);
    }

    [Fact]
    public void Without_a_welcome_the_slim_row_stays_and_the_frame_name_hint_only_hides_it_for_one_and_a_half_seconds()
    {
        RunInNode(Page + """
            const page = docked();
            page.document.documentElement.dataset.shipDockPending = '1';
            tick(1499);
            assert.strictEqual(page.document.documentElement.dataset.shipDockPending, '1');
            tick(1);
            assert.strictEqual(page.document.documentElement.dataset.shipDockPending, undefined);
            assert.strictEqual(page.document.documentElement.dataset.shipHost, undefined);

            const hint = vm.createContext({ window: { name: 'dock-v1' }, document: { documentElement: { dataset: { shipEmbed: 'framed' } } },
              setTimeout: (run, ms) => { timers.push({ at: now + ms, run }); } });
            vm.runInContext(fs.readFileSync(`${dir}/dock-protocol.js`, 'utf8'), hint);
            vm.runInContext(fs.readFileSync(`${dir}/dock-hint.js`, 'utf8'), hint);
            assert.strictEqual(hint.document.documentElement.dataset.shipDockPending, '1');
            tick(1500);
            assert.strictEqual(hint.document.documentElement.dataset.shipDockPending, undefined);
            """);
    }

    [Fact]
    public void Only_the_parent_on_a_paired_origin_with_a_well_formed_message_is_heard_and_only_for_what_was_granted()
    {
        RunInNode(Page + """
            const page = docked();
            tick(0);
            page.send({ dock: 1, type: 'dock:theme', mode: 'dark' });
            assert.strictEqual(page.document.documentElement.dataset.shipHostTheme, undefined, 'nothing before welcome');
            page.send(welcome(['theme']), { origin: 'null' });
            page.send(welcome(['theme']), { origin: 'https://evil.example.com' });
            page.send(welcome(['theme']), { source: {} });
            page.send(welcome(['theme'], { dock: 2, version: 2 }));
            page.send(Object.assign(welcome(['theme']), { type: 'welcome' }));
            page.send(Object.assign(welcome(['theme']), { padding: 'x'.repeat(17 * 1024) }));
            page.send(Object.assign(welcome(['theme']), { padding: '\u754c'.repeat(8000) }), {});
            assert.strictEqual(page.document.documentElement.dataset.shipHost, undefined, 'none of those count');

            page.send(welcome(['theme', 'search', 'made-up'], { theme: { mode: 'dark' } }));
            assert.strictEqual(page.document.documentElement.dataset.shipHostTheme, 'dark', 'welcome.theme applies');
            assert.strictEqual(page.document.documentElement.dataset.shipHost, undefined, 'without sections granted, SHIP keeps its own row');
            page.send({ dock: 1, type: 'dock:theme', mode: 'light' }, { origin: 'https://other.example.com' });
            assert.strictEqual(page.document.documentElement.dataset.shipHostTheme, 'dark', 'only the host that welcomed the page');
            page.send({ dock: 1, type: 'dock:theme', mode: 'purple' });
            assert.strictEqual(page.document.documentElement.dataset.shipHostTheme, 'dark');
            page.send({ dock: 1, type: 'dock:theme', mode: 'light' });
            assert.strictEqual(page.document.documentElement.dataset.shipHostTheme, 'light');
            page.send({ dock: 1, type: 'dock:navigate', path: '/people' });
            assert.strictEqual(page.location.assigned, null, 'navigate was not granted');
            """);
    }

    [Fact]
    public void Navigation_from_the_host_only_goes_to_SHIP_pages_it_may_open_and_at_most_four_a_second()
    {
        RunInNode(Page + """
            const page = docked();
            tick(0);
            page.send(welcome(['navigate']));
            for (const path of ['//evil.example', '/a/..//x.example', '/./%2e%2e//x.example', '/\\evil.example', '/\t/evil.example', 'https://evil.example/', 'javascript:alert(1)', '/me x',
                '/signin', '/Sign%69n', '/password', '/forgot', '/register', '/set-password?token=x', '/auth/signout', '/connect/dock?dock=1',
                '/settings', '/secure-account?t=abc', '/admin/objects/1/delegate', '/admin/users/1?do=reset', '/admin/users/1?%64o=unlock', '/x'.repeat(1100)]) {
              page.send({ dock: 1, type: 'dock:navigate', path });
              tick(300);
            }
            assert.strictEqual(page.location.assigned, null);
            page.send({ dock: 1, type: 'dock:navigate', path: '/people?q=ann#ignored' });
            assert.strictEqual(page.location.assigned, '/people?q=ann', 'the fragment is dropped');
            page.barElement.dataset.shipLive = '1';
            tick(1000);
            for (let i = 0; i < 6; i++) { page.send({ dock: 1, type: 'dock:navigate', path: `/admin/users/${i}` }); }
            assert.deepStrictEqual(page.window.blazor, ['/admin/users/0', '/admin/users/1', '/admin/users/2', '/admin/users/3'], 'live pages navigate inside; the rest is over the rate');
            """);
    }

    [Fact]
    public void After_welcome_SHIP_sends_its_location_and_live_sections_and_console_sections_only_to_a_host_allowed_the_console()
    {
        RunInNode(Page + """
            const sections = JSON.stringify([
              { id: 'home', label: 'Home', path: '/', console: false },
              { id: 'me', label: 'My  profile\u202e', path: '/me', console: false },
              { id: 'admin', label: 'Admin', path: '/admin', console: true },
              { id: 'BAD id', label: 'Bad', path: '/bad', console: false },
            ]);
            const page = docked({ bar: { shipSections: sections, shipCurrent: 'me', shipBadge: JSON.stringify({ tone: 'warning', label: 'Your password expires in 3 days', reason: 'password-expiry' }) } });
            tick(0);
            page.send(welcome(['navigate', 'sections']));
            assert.deepStrictEqual(ofType(page, 'dock:location').map((m) => m.data), [{ dock: 1, type: 'dock:location', path: '/me', title: 'My profile' }]);
            assert.deepStrictEqual(ofType(page, 'dock:sections').map((m) => m.data), [{ dock: 1, type: 'dock:sections',
              items: [{ id: 'home', label: 'Home', path: '/' }, { id: 'me', label: 'My profile', path: '/me' }], current: 'me' }]);
            assert.strictEqual(ofType(page, 'dock:badge').length, 0, 'badge was not granted');

            page.barElement.dataset.shipSignedIn = 'false';
            page.location.pathname = '/signin';
            page.changed();
            tick(100);
            assert.deepStrictEqual(ofType(page, 'dock:sections').pop().data.items, [], 'signed out: no sections');

            const allowed = docked({ dataset: { shipDockHosts: hosts, shipConsoleOrigins: '["https://homepage.example.com"]' }, bar: { shipSections: sections, shipCurrent: 'admin' } });
            tick(0);
            allowed.send(welcome(['sections', 'badge']));
            assert.deepStrictEqual(ofType(allowed, 'dock:sections').pop().data.items.map((item) => item.id), ['home', 'me', 'admin']);
            """);
    }

    [Fact]
    public void Badges_go_out_at_most_once_a_second_with_the_latest_one_sent_when_the_second_is_up()
    {
        RunInNode(Page + """
            const badge = (label) => JSON.stringify({ tone: 'info', label, reason: 'recovery-missing' });
            const page = docked({ bar: { shipBadge: badge('First') } });
            tick(0);
            page.send(welcome(['badge']));
            assert.deepStrictEqual(ofType(page, 'dock:badge').map((m) => m.data.badge.label), ['First']);
            page.barElement.dataset.shipBadge = badge('Second');
            page.changed();
            tick(60);
            page.barElement.dataset.shipBadge = 'null';
            page.changed();
            tick(60);
            assert.strictEqual(ofType(page, 'dock:badge').length, 1, 'over the rate');
            tick(1500);
            assert.deepStrictEqual(ofType(page, 'dock:badge').pop().data, { dock: 1, type: 'dock:badge', badge: null }, 'the latest one, cleared');
            """);
    }

    [Fact]
    public void Each_search_gets_exactly_one_reply_within_the_timeout_with_navigation_items_only_and_at_most_four_a_second()
    {
        RunInNode(Page + """
            (async () => {
              const page = docked();
              tick(0);
              page.send(welcome(['search']));
              const calls = [];
              let answer;
              page.window.shipFrame.connect({ invokeMethodAsync: (method, query, origin) => { calls.push([method, query, origin]); return new Promise((resolve) => { answer = resolve; }); } });

              page.send({ dock: 1, type: 'dock:search', requestId: 'bad id!', query: 'ann' });
              page.send({ dock: 1, type: 'dock:search', requestId: 'r1', query: 'x'.repeat(101) });
              assert.strictEqual(calls.length, 0, 'a bad request id or an over-long query is dropped');

              page.send({ dock: 1, type: 'dock:search', requestId: 'r1', query: 'ann' });
              page.send({ dock: 1, type: 'dock:search', requestId: 'r2', query: 'ann' });
              assert.deepStrictEqual(calls, [['Search', 'ann', 'https://homepage.example.com']], 'one in flight');
              answer([
                { kind: 'page', label: 'My profile', path: '/me' },
                { kind: 'action', label: 'Reset password for Ann', path: '/admin/users/1?do=reset' },
                { kind: 'user', label: 'Ann Example', detail: 'ann.example · Staff', path: '/admin/users/1' },
                { kind: 'user', label: 'Off site', path: '//evil.example' },
                { kind: 'page', label: 'Change password', path: '/password' },
              ]);
              await flush();
              assert.deepStrictEqual(ofType(page, 'dock:results').map((m) => m.data), [{ dock: 1, type: 'dock:results', requestId: 'r1', items: [
                { kind: 'page', label: 'My profile', path: '/me' },
                { kind: 'user', label: 'Ann Example', detail: 'ann.example · Staff', path: '/admin/users/1' }] }]);

              // The directory never answers: an empty reply still goes out in time, and a late answer is dropped.
              page.send({ dock: 1, type: 'dock:search', requestId: 'r3', query: 'bob' });
              tick(449);
              assert.strictEqual(ofType(page, 'dock:results').length, 1);
              tick(1);
              assert.deepStrictEqual(ofType(page, 'dock:results').pop().data.items, []);
              answer([{ kind: 'page', label: 'Late', path: '/me' }]);
              await flush();
              assert.strictEqual(ofType(page, 'dock:results').length, 2, 'exactly one reply per search');

              // Rate: four a second.
              page.window.shipFrame.connect({ invokeMethodAsync: () => Promise.resolve([]) });
              tick(1000);
              for (let i = 0; i < 6; i++) { page.send({ dock: 1, type: 'dock:search', requestId: `q${i}`, query: 'ann' }); await flush(); }
              assert.strictEqual(ofType(page, 'dock:results').length, 6);
              console.log('passed');
            })().catch((error) => { console.error(error); process.exit(1); });
            """, reportsItself: true);
    }

    [Fact]
    public void Ctrl_K_opens_the_hosts_palette_when_granted_and_leaves_plain_Ctrl_K_in_a_text_field_alone_on_a_Mac()
    {
        RunInNode(Page + """
            const page = docked();
            tick(0);
            const key = (extra) => Object.assign({ key: 'k', ctrlKey: true, metaKey: false, target: {} }, extra);
            // The page's own key listener, so pages without SHIP's palette (the sign-in button page) hand the key on too.
            const press = (extra) => {
              const event = Object.assign(key(extra), { altKey: false, shiftKey: false, prevented: false, stopped: false,
                preventDefault() { this.prevented = true; }, stopImmediatePropagation() { this.stopped = true; } });
              page.listeners.keydown.forEach((handler) => handler(event));
              return event;
            };
            assert.strictEqual(page.window.shipFrame.onShortcut(key()), false, 'not before welcome');
            let event = press();
            assert.ok(!event.prevented && !event.stopped, 'SHIP\'s own palette gets it');
            page.send(welcome(['shortcuts']));
            event = press();
            assert.ok(event.prevented && event.stopped, 'the host takes it and SHIP\'s palette never sees it');
            assert.deepStrictEqual(ofType(page, 'dock:shortcut').map((m) => m.data), [{ dock: 1, type: 'dock:shortcut', name: 'search' }]);
            assert.ok(!press({ key: 'j' }).stopped);
            press();
            press();
            assert.strictEqual(ofType(page, 'dock:shortcut').length, 2, 'two a second');
            """);
    }

    [Fact]
    public void A_console_page_reached_inside_the_live_page_reloads_once_when_the_browser_doesnt_say_who_the_parent_is()
    {
        RunInNode(Page + """
            // Firefox has no location.ancestorOrigins, and a portal allowed by the container's settings sends no welcome.
            const elements = {};
            const page = makePage({ elements, dataset: { shipDockHosts: '[]', shipConsoleOrigins: JSON.stringify(['https://homepage.example.com']) } });
            tick(100);
            assert.strictEqual(page.location.reloaded, 0);
            elements['[data-ship-console-check]'] = {};
            page.changed();
            tick(50);
            assert.strictEqual(page.location.reloaded, 1, 'the browser checks the CSP again');
            page.changed();
            tick(50);
            assert.strictEqual(page.location.reloaded, 1, 'once a minute');

            const later = {};
            const known = makePage({ elements: later, dataset: { shipDockHosts: '[]', shipConsoleOrigins: JSON.stringify(['https://console.example.com']) } });
            known.location.ancestorOrigins = ['https://homepage.example.com'];
            later['[data-ship-console-check]'] = {};
            known.changed();
            tick(50);
            assert.strictEqual(known.location.reloaded, 0, 'a parent the browser names and that isn\'t allowed the console');
            """);
    }

    [Fact]
    public void The_sign_in_button_page_in_the_whole_window_goes_straight_to_the_page()
    {
        RunInNode(Page + """
            const page = makePage({ framed: false, hash: '#k', elements: { 'a[data-ship-popup-page]': { dataset: { shipPopupPage: '/signin' } } } });
            assert.strictEqual(page.location.replaced, '/signin#k');
            const odd = makePage({ framed: false, elements: { 'a[data-ship-popup-page]': { dataset: { shipPopupPage: '//evil.example' } } } });
            assert.strictEqual(odd.location.replaced, '/');
            """);
    }

    [Fact]
    public void A_password_page_opens_in_a_popup_and_the_frame_carries_on_when_the_popup_says_so_on_the_channel_even_without_an_opener()
    {
        RunInNode(Page + """
            const link = { dataset: { shipPopup: '/me', shipPopupKind: 'signin' }, href: '/signin?returnUrl=%2Fauth%2Fpopup-done&ship-popup=1',
              getAttribute() { return this.href; }, setAttribute(name, value) { this[name] = value; } };
            const reload = { hidden: true };
            const frame = docked({ pathname: '/in-own-window', elements: { 'a[data-ship-popup]': link, '[data-ship-popup-reload]': reload } });
            let prevented = false;
            const target = Object.assign(new frame.context.Element(), { closest: (selector) => selector.includes('a[data-ship-popup]') ? link : null });
            frame.docListeners.click.forEach((handler) => handler({ button: 0, target, preventDefault: () => { prevented = true; } }));
            assert.deepStrictEqual(frame.window.opened.map((popup) => popup.url), ['/signin?returnUrl=%2Fauth%2Fpopup-done&ship-popup=1']);
            assert.ok(prevented, 'the popup opened, so the link does nothing more');
            assert.strictEqual(reload.hidden, false, '"Finished? Reload" shows');

            // A set-password link keeps its token (in the fragment) in the popup and in the new-tab fallback.
            const tokenLink = { dataset: { shipPopup: '/' }, href: '/set-password?ship-popup=1',
              getAttribute() { return this.href; }, setAttribute(name, value) { this[name] = value; } };
            const withToken = docked({ pathname: '/in-own-window', hash: '#t=abc', elements: { 'a[data-ship-popup]': tokenLink, 'a[data-ship-popup][href]': tokenLink } });
            assert.strictEqual(tokenLink.href, '/set-password?ship-popup=1#t=abc');
            const tokenTarget = Object.assign(new withToken.context.Element(), { closest: (selector) => selector.includes('a[data-ship-popup]') ? tokenLink : null });
            withToken.docListeners.click.forEach((handler) => handler({ button: 0, target: tokenTarget, preventDefault: () => {} }));
            assert.deepStrictEqual(withToken.window.opened.map((popup) => popup.url), ['/set-password?ship-popup=1#t=abc']);

            // Asked to sign in again right after a finished popup (a portal on another site): say so.
            const crossSite = { hidden: true };
            docked({ pathname: '/in-own-window', session: { 'ship-popup-finished': String(now - 5000) },
              elements: { 'a[data-ship-popup][href]': link, '[data-ship-popup-cross-site]': crossSite } });
            assert.strictEqual(crossSite.hidden, false);

            // On a portal on another site no message arrives; "Finished? Reload" on the sign-in launcher counts.
            const reloadButton = { hidden: false };
            const cross = docked({ pathname: '/in-own-window', elements: { 'a[data-ship-popup]': link, '[data-ship-popup-reload]': reloadButton } });
            const reloadTarget = Object.assign(new cross.context.Element(), { closest: (selector) => selector === '[data-ship-popup-reload]' ? reloadButton : null });
            cross.docListeners.click.forEach((handler) => handler({ button: 0, target: reloadTarget, preventDefault: () => {} }));
            assert.strictEqual(cross.location.assigned, '/me');
            assert.notStrictEqual(cross.store.getItem('ship-popup-finished'), null);

            // Not after a page that only takes a password (it signs nobody in).
            const quiet = { hidden: true };
            docked({ pathname: '/in-own-window', session: { 'ship-popup-finished': String(now - 5000) },
              elements: { 'a[data-ship-popup][href]': tokenLink, '[data-ship-popup-cross-site]': quiet } });
            assert.strictEqual(quiet.hidden, true);
            """);
        // The popup's last page, with no opener (COOP cut it off), tells the frame on the channel and closes.
        RunInNode(Page + """
            const frame = docked({ pathname: '/in-own-window', elements: { 'a[data-ship-popup]': { dataset: { shipPopup: '/me' } } } });
            const popup = makePage({ framed: false, pathname: '/auth/popup-done', opener: null,
              elements: { '[data-ship-popup-done]': { dataset: { shipPopupDone: 'signin' } } } });
            assert.strictEqual(frame.location.assigned, '/me', 'the frame goes where sign-in was meant to lead');
            tick(200);
            assert.strictEqual(popup.window.closed, true);

            // A change-password popup: the flag from its first page, then the success state tells the frame.
            const second = docked({ pathname: '/in-own-window', elements: { 'a[data-ship-popup]': { dataset: { shipPopup: '/' } } } });
            const close = { hidden: true, addEventListener: (type, handler) => { close.clicked = handler; } };
            const passwordPopup = makePage({ framed: false, pathname: '/password', search: '?ship-popup=1',
              elements: { '[data-ship-popup-done]': { dataset: { shipPopupDone: 'done' } }, '[data-ship-popup-close]': close } });
            assert.strictEqual(second.location.assigned, '/');
            assert.strictEqual(close.hidden, false, '"Close this window" shows');
            assert.strictEqual(passwordPopup.store.getItem('ship-popup'), null);

            // A success state seen without having been opened as a popup says nothing.
            const third = docked({ pathname: '/in-own-window', elements: { 'a[data-ship-popup]': { dataset: { shipPopup: '/' } } } });
            makePage({ framed: false, pathname: '/password', elements: { '[data-ship-popup-done]': { dataset: { shipPopupDone: 'done' } } } });
            assert.strictEqual(third.location.assigned, null);
            """);
    }

    [Fact]
    public void A_page_rendered_for_the_top_level_but_shown_inside_another_shows_only_open_in_a_new_tab()
    {
        RunInNode(Page + """
            const page = makePage({ framed: false, top: {} });
            assert.strictEqual(page.document.documentElement.dataset.shipUnframed, '1');
            const [notice] = page.document.body.children;
            assert.strictEqual(notice.className, 'ship-unframed-notice');
            assert.strictEqual(notice.children[1].textContent, 'Open in a new tab');
            assert.strictEqual(notice.children[1].target, '_blank');
            assert.strictEqual(page.posted.length, 0, 'and it says nothing to the page around it');
            """);
    }

    private static void RunInNode(string script, bool reportsItself = false)
    {
        var node = (Environment.GetEnvironmentVariable("PATH") ?? string.Empty).Split(Path.PathSeparator, StringSplitOptions.RemoveEmptyEntries)
            .Select(directory => Path.Combine(directory, OperatingSystem.IsWindows() ? "node.exe" : "node"))
            .FirstOrDefault(File.Exists);
        Assert.SkipWhen(node is null, "Node isn't installed.");

        var directory = new DirectoryInfo(AppContext.BaseDirectory);
        while (!File.Exists(Path.Combine(directory!.FullName, "Ship.slnx")))
        {
            directory = directory.Parent;
        }

        var scripts = Path.Combine(directory.FullName, "src", "Ship.Portal", "wwwroot", "js");
        using var process = Process.Start(new ProcessStartInfo(node!, ["-", scripts])
        {
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            StandardInputEncoding = new System.Text.UTF8Encoding(false),
            StandardOutputEncoding = System.Text.Encoding.UTF8,
            StandardErrorEncoding = System.Text.Encoding.UTF8,
        })!;
        process.StandardInput.Write(reportsItself ? script : script + "\nconsole.log('passed');\n");
        process.StandardInput.Close();
        var output = process.StandardOutput.ReadToEndAsync(TestContext.Current.CancellationToken);
        var errors = process.StandardError.ReadToEndAsync(TestContext.Current.CancellationToken);
        if (!process.WaitForExit(TimeSpan.FromMinutes(1)))
        {
            process.Kill(entireProcessTree: true);
            Assert.Fail("The script didn't finish within a minute.");
        }

        Assert.True(process.ExitCode == 0, errors.Result + output.Result);
        Assert.Contains("passed", output.Result, StringComparison.Ordinal);
    }
}
