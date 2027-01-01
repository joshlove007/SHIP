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

        const makePage = ({ framed = true, dataset = {}, search = '', hash = '', pathname = '/me', bar = {}, elements = {}, opener = null, top = null, session = {}, keepsCookies = true }) => {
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
            documentElement: { dataset: Object.assign(framed ? { shipEmbed: 'framed' } : {}, dataset),
              style: { values: {}, setProperty(name, value) { this.values[name] = value; }, removeProperty(name) { delete this.values[name]; } } },
            querySelector: (selector) => selector === '[data-ship-framed-bar]' ? barElement : (elements[selector] || null),
            addEventListener: (type, handler) => { (docListeners[type] ||= []).push(handler); },
            body: { children: [], append(...nodes) { this.children.push(...nodes); } },
            createElement: (tag) => ({ tag, children: [], append(...nodes) { this.children.push(...nodes); } }),
          };
          if (!keepsCookies) {
            Object.defineProperty(document, 'cookie', { get: () => '', set: () => {} });
          }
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
          window.top = top || (framed ? parent : window);
          window.self = window;
          class MutationObserver { constructor(callback) { this.callback = callback; observers.push(this); } observe() {} disconnect() {} }
          const observers = [];
          const context = {
            window, document, location, navigator: { platform: 'Win32', userAgent: 'test' }, URL, URLSearchParams, JSON, Date: { now: () => now },
            history: { state: null, replaced: [], replaceState(state, title, url) { this.replaced.push(url); } },
            setTimeout: (run, ms) => { const timer = { at: now + (ms || 0), run }; timers.push(timer); return timer; },
            clearTimeout: (timer) => { timers = timers.filter((other) => other !== timer); },
            BroadcastChannel, MutationObserver, TextEncoder, Element: class {}, Promise, Map, Set, WeakSet, Number, Array, Object, Math, String, decodeURIComponent,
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
          { origin: 'https://homepage.example.com', capabilities: ['theme', 'navigate', 'sections', 'badge', 'search', 'shortcuts', 'status'] },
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
              capabilities: ['theme', 'navigate', 'sections', 'badge', 'search', 'shortcuts', 'status'], fullApp: false });
            assert.deepStrictEqual(hellos[1].data.capabilities, ['theme'], 'each host is told only what SHIP approved for it');
            const full = docked({ dataset: { shipDockHosts: JSON.stringify([{ origin: 'https://homepage.example.com', capabilities: [], fullApp: true }]) } });
            tick(0);
            assert.strictEqual(ofType(full, 'dock:hello')[0].data.fullApp, true);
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
    public void A_silent_sign_in_runs_in_a_hidden_frame_and_only_a_sign_in_moves_the_page()
    {
        RunInNode(Page + """
            const silent = (extra = {}) => makePage(Object.assign({ pathname: '/dock/surface/account-profile',
              dataset: { shipSilent: '/auth/entra/silent?returnUrl=%2Fme', shipAccountOrigins: '["https://homepage.example.com"]',
                shipDockHosts: hosts, shipApp: '{}' }, bar: { shipSignedIn: 'false' } }, extra));
            const answer = (page, result) => {
              const frame = page.document.body.children[0];
              frame.contentDocument = { documentElement: { dataset: result === undefined ? {} : { shipSilentResult: result } } };
              frame.onload();
            };

            const page = silent();
            const frame = page.document.body.children[0];
            assert.strictEqual(frame.tag, 'iframe');
            assert.strictEqual(frame.hidden, true);
            assert.strictEqual(frame.src, '/auth/entra/silent?returnUrl=%2Fme');
            answer(page, undefined);
            answer(page, '');
            answer(page, 'https://evil.example.com/');
            Object.defineProperty(frame, 'contentDocument', { configurable: true, get: () => { throw new Error('cross-origin'); } });
            frame.onload();
            assert.strictEqual(page.location.replaced, undefined, 'the page stays as it is');
            delete frame.contentDocument;
            answer(page, '/signin/code');
            assert.strictEqual(page.location.replaced, undefined, 'a code is only asked for in a host known to allow it');
            tick(0);
            page.send(welcome(['theme']));
            answer(page, '/signin/code');
            assert.strictEqual(page.location.replaced, '/signin/code');

            const other = silent();
            answer(other, '/me');
            assert.strictEqual(other.location.replaced, '/me');

            const fragment = silent();
            answer(fragment, '/me#sessions');
            assert.strictEqual(fragment.location.replaced, '/me#sessions');

            // Back to the surface itself, at a card: a reload keeps the fragment, where going to the address would drop it.
            const card = silent({ hash: '#authenticator' });
            answer(card, '/dock/surface/account-profile');
            assert.strictEqual(card.location.reloaded, 1);
            assert.strictEqual(card.location.replaced, undefined);

            assert.strictEqual(silent({ keepsCookies: false }).document.body.children.length, 0, 'a portal on another site keeps cookies out');
            assert.strictEqual(silent({ session: { 'ship-silent-started': '0' } }).document.body.children.length, 1);
            now = 100000;
            assert.strictEqual(silent({ session: { 'ship-silent-started': '99000' } }).document.body.children.length, 0, 'another surface is at it');

            const waiting = silent({ session: { 'ship-silent-started': '99000' }, dataset: { shipSurface: 'account.security' } });
            new BroadcastChannel('ship-dock-auth').postMessage({ ship: 'silent-done' });
            assert.strictEqual(waiting.location.reloaded, 1, 'the other surface shows the person too');
            """);
    }

    [Fact]
    public void Other_frames_hear_of_a_silent_sign_in_only_once_there_is_a_session()
    {
        RunInNode(Page + """
            const page = (extra = {}) => makePage(Object.assign({ bar: { shipSignedIn: 'false' },
              dataset: { shipAccountOrigins: '["https://homepage.example.com"]', shipDockHosts: hosts, shipApp: '{}' } }, extra));
            const offer = { shipSilent: '/auth/entra/silent?returnUrl=%2Fme%23sessions', shipDockHosts: hosts, shipApp: '{}',
              shipAccountOrigins: '["https://homepage.example.com"]' };
            const heard = [];
            new BroadcastChannel('ship-dock-auth').onmessage = (event) => heard.push(event.data.ship);
            now = 100000;
            const surface = page({ dataset: { shipSurface: 'account.profile' } });
            const asking = page({ pathname: '/signin', search: '?error=admin_reauth_required' });

            const first = page({ dataset: offer });
            const frame = first.document.body.children[0];
            tick(0);
            first.send(welcome(['theme']));
            frame.contentDocument = { documentElement: { dataset: { shipSilentResult: '/signin/code' } } };
            frame.onload();
            assert.strictEqual(first.location.replaced, '/signin/code');
            assert.deepStrictEqual(heard, [], 'no session before the code');
            assert.strictEqual(surface.location.reloaded, 0);

            const step = { 'ship-silent-step': String(now) };
            const code = page({ session: step, pathname: '/signin/code' });
            assert.deepStrictEqual(heard, [], 'still none on the code page');
            const waiting = page({ pathname: '/signin', dataset: offer, session: { 'ship-silent-started': String(now) } });
            assert.strictEqual(waiting.document.body.children.length, 0);
            page({ session: step, bar: { shipSignedIn: 'true' } });
            assert.deepStrictEqual(heard, ['silent-done']);
            assert.strictEqual(surface.location.reloaded, 1);
            assert.strictEqual(waiting.location.replaced, '/me#sessions', 'a sign-in page goes on to what it was for');
            assert.strictEqual(asking.location.replaced, undefined, 'one that asks again stays');
            assert.strictEqual(asking.location.reloaded, 0);
            assert.strictEqual(code.location.reloaded, 0);
            """);
    }

    [Fact]
    public void The_ask_again_page_goes_on_with_the_cards_fragment_and_only_within_SHIP()
    {
        RunInNode("""
            const fs = require('fs');
            const vm = require('vm');
            const assert = require('assert');
            const run = (onward, hash) => {
              const location = { hash, replaced: null, replace(url) { this.replaced = url; } };
              vm.runInNewContext(fs.readFileSync(`${process.argv[2]}/onward.js`, 'utf8'),
                { location, document: { documentElement: { dataset: onward === null ? {} : { shipOnward: onward } } } });
              return location.replaced;
            };
            assert.strictEqual(run('/auth/entra/callback?state=s&again=1', '#authenticator'), '/auth/entra/callback?state=s&again=1#authenticator');
            assert.strictEqual(run('/auth/entra/callback?again=1', ''), '/auth/entra/callback?again=1');
            assert.strictEqual(run('//evil.example/x', '#a'), null);
            assert.strictEqual(run('https://evil.example/x', '#a'), null);
            assert.strictEqual(run('/\\evil.example', '#a'), null);
            assert.strictEqual(run(null, '#a'), null);
            """);
    }

    [Fact]
    public void A_card_that_signed_itself_in_on_the_way_tells_the_other_frames_and_drops_the_mark()
    {
        RunInNode(Page + """
            const heard = [];
            new BroadcastChannel('ship-dock-auth').onmessage = (event) => heard.push(event.data.ship);
            const card = (extra = {}) => makePage(Object.assign({ pathname: '/dock/surface/account-security', hash: '#authenticator',
              dataset: { shipSurface: 'account.security', shipDockHosts: hosts, shipApp: '{}' } }, extra));

            const done = card({ search: '?auto=done&x=1' });
            assert.deepStrictEqual(done.context.history.replaced, ['/dock/surface/account-security?x=1#authenticator']);
            assert.deepStrictEqual(heard, ['silent-done']);

            const alone = card({ search: '?auto=done' });
            assert.deepStrictEqual(alone.context.history.replaced, ['/dock/surface/account-security#authenticator']);
            assert.strictEqual(heard.length, 2);

            // Not signed in after all (a browser that kept the cookie out), or not a card: nothing to tell.
            card({ search: '?auto=done', bar: { shipSignedIn: 'false' } });
            makePage({ pathname: '/me', search: '?auto=done', dataset: { shipDockHosts: hosts, shipApp: '{}' } });
            assert.strictEqual(heard.length, 2);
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
    public void A_hosts_accent_colors_the_page_the_way_an_admins_accent_would_and_anything_else_leaves_SHIPs_own()
    {
        string[] accents = ["#ff8800", "#facc15", "#1d4ed8", "#0b1220", "#ffffff"];
        static object Tokens(MudBlazor.Palette palette) => new { primary = Hex(palette.Primary), text = Hex(palette.PrimaryContrastText), secondary = Hex(palette.Secondary) };
        var expected = System.Text.Json.JsonSerializer.Serialize(accents.ToDictionary(accent => accent, accent =>
        {
            var theme = Ship.Portal.Components.Layout.ShipTheme.For(accent);
            return new { light = Tokens(theme.PaletteLight), dark = Tokens(theme.PaletteDark) };
        }));

        RunInNode(Page + $$"""
            const expected = {{expected}};
            const tokens = (style) => ({ primary: style['--mud-palette-primary'], text: style['--mud-palette-primary-text'], secondary: style['--mud-palette-secondary'] });
            const page = docked();
            const style = page.document.documentElement.style.values;
            tick(0);
            page.send(welcome(['theme'], { theme: { mode: 'dark', accent: '#ff8800' } }));
            assert.deepStrictEqual(tokens(style), expected['#ff8800'].dark, 'welcome.theme.accent applies, shaded for dark mode');
            assert.strictEqual(style['--mud-palette-primary-rgb'], style['--mud-palette-primary'].slice(1).match(/../g).map((part) => parseInt(part, 16)).join(','));
            assert.match(style['--mud-palette-primary-hover'], /^rgba\(\d+,\d+,\d+,0\.06\)$/);
            assert.strictEqual(style['--ship-action-start'], 'var(--mud-palette-primary)', 'main buttons take the accent gradient');
            for (const accent of Object.keys(expected)) {
              for (const mode of ['light', 'dark']) {
                page.send({ dock: 1, type: 'dock:theme', mode, accent });
                assert.deepStrictEqual(tokens(style), expected[accent][mode], `${accent} in ${mode} mode, as ShipTheme makes it`);
              }
            }

            for (const accent of ['#FF8800', '#f80', 'orange', '#ff880000', ' #ff8800', 16746496, null, { accent: '#ff8800' }]) {
              page.send({ dock: 1, type: 'dock:theme', mode: 'light', accent: '#ff8800' });
              page.send({ dock: 1, type: 'dock:theme', mode: 'dark', accent });
              assert.deepStrictEqual(style, {}, `${JSON.stringify(accent)} is ignored and SHIP's own accent comes back`);
              assert.strictEqual(page.document.documentElement.dataset.shipHostTheme, 'dark', 'the mode still applies');
            }

            page.send({ dock: 1, type: 'dock:theme', mode: 'light', accent: '#ff8800' });
            page.send({ dock: 1, type: 'dock:theme', mode: 'dark' });
            assert.deepStrictEqual(style, {}, 'no accent: SHIP\'s own');

            const ungranted = docked();
            tick(0);
            ungranted.send(welcome(['sections'], { theme: { mode: 'dark', accent: '#ff8800' } }));
            ungranted.send({ dock: 1, type: 'dock:theme', mode: 'dark', accent: '#ff8800' });
            assert.deepStrictEqual(ungranted.document.documentElement.style.values, {}, 'only with theme granted');
            """);
    }

    [Fact]
    public void A_host_naming_someone_else_gets_switch_account_instead_of_the_page_and_only_for_a_valid_subject_and_a_known_session()
    {
        RunInNode(Page + """
            const me = '6f1c2a3b-4d5e-4f60-8a9b-0c1d2e3f4a5b';
            const other = '04030201-0605-0807-090a-0b0c0d0e0f10';
            const sections = JSON.stringify([{ id: 'me', label: 'My profile', path: '/me', console: false }]);
            const badge = JSON.stringify({ tone: 'warning', label: 'Your password expires in 3 days', reason: 'password-expiry' });
            const start = (bar, subject) => {
              const page = docked({ bar: Object.assign({ shipSections: sections, shipCurrent: 'me', shipBadge: badge }, bar) });
              tick(0);
              page.send(welcome(['sections', 'badge', 'search'], subject === undefined ? {} : { subject }));
              return page;
            };
            const shown = (page) => page.document.documentElement.dataset.shipOtherPerson === undefined && ofType(page, 'dock:sections').pop().data.items.length === 1;

            const same = start({ shipPerson: me }, { kind: 'user', id: me });
            assert.ok(shown(same), 'the same person: the page as usual');
            assert.strictEqual(same.document.documentElement.dataset.shipSamePerson, '1', 'and the footer leaves out its own "Signed in as"');
            assert.strictEqual(start({ shipPerson: me }).document.documentElement.dataset.shipSamePerson, undefined, 'not without a subject');
            assert.strictEqual(start({ shipPerson: me }, { kind: 'user', id: other, name: 'Ann' }).document.documentElement.dataset.shipOtherPerson, '1',
              'fields SHIP doesn\'t know are ignored (§6)');

            const someoneElse = start({ shipPerson: me }, { kind: 'user', id: other });
            assert.strictEqual(someoneElse.document.documentElement.dataset.shipOtherPerson, '1');
            assert.strictEqual(someoneElse.document.documentElement.dataset.shipSamePerson, undefined);
            assert.deepStrictEqual(ofType(someoneElse, 'dock:sections').pop().data.items, [], 'no sections of this account in the host');
            assert.strictEqual(ofType(someoneElse, 'dock:badge').length, 0, 'nor its badge');
            someoneElse.send({ dock: 1, type: 'dock:search', requestId: 'r1', query: 'ann' });
            assert.deepStrictEqual(ofType(someoneElse, 'dock:results').map((m) => m.data.items), [[]], 'nor its search');

            for (const subject of [{ kind: 'user', id: other.toUpperCase() }, { kind: 'user', id: `{${other}}` }, { kind: 'user', id: other.replace(/-/g, '') },
                { kind: 'group', id: other }, { id: other }, [other], other, null]) {
              assert.ok(shown(start({ shipPerson: me }, subject)), `${JSON.stringify(subject)} is no subject`);
            }

            assert.ok(shown(start({}, { kind: 'user', id: other })), 'a session from before the ticket carried the objectGUID: nothing to compare');
            assert.ok(shown(start({ shipPerson: me })), 'no subject: nothing to compare');
            """);
    }

    [Fact]
    public void With_many_paired_hosts_the_first_location_and_sections_still_reach_the_host_once_the_hellos_used_up_the_rate()
    {
        RunInNode(Page + """
            const many = JSON.stringify(Array.from({ length: 20 }, (_, i) => ({
              origin: i === 0 ? 'https://homepage.example.com' : `https://host${i}.example.com`, capabilities: ['navigate', 'sections'] })));
            const sections = JSON.stringify([{ id: 'me', label: 'My profile', path: '/me', console: false }]);
            const page = docked({ dataset: { shipDockHosts: many, shipConsoleOrigins: '[]' }, bar: { shipSections: sections, shipCurrent: 'me' } });
            tick(0);
            tick(500);
            tick(500);
            assert.strictEqual(ofType(page, 'dock:hello').length, 60);
            page.send(welcome(['navigate', 'sections']));
            tick(300);
            assert.deepStrictEqual(ofType(page, 'dock:location').map((m) => m.data.path), ['/me']);
            assert.deepStrictEqual(ofType(page, 'dock:sections').map((m) => m.data.items.map((item) => item.id)), [['me']]);
            """);
    }

    private static string Hex(MudBlazor.Utilities.MudColor color) => color.ToString(MudBlazor.Utilities.MudColorOutputFormats.Hex).ToLowerInvariant();

    [Fact]
    public void Navigation_from_the_host_only_goes_to_SHIP_pages_it_may_open_and_at_most_four_a_second()
    {
        RunInNode(Page + """
            const page = docked();
            tick(0);
            page.send(welcome(['navigate']));
            for (const path of ['//evil.example', '/a/..//x.example', '/./%2e%2e//x.example', '/\\evil.example', '/\t/evil.example', 'https://evil.example/', 'javascript:alert(1)', '/me x',
                '/signin', '/Sign%69n', '/password', '/forgot', '/register', '/set-password?token=x', '/auth/signout', '/connect/dock?dock=1',
                '/oidc/jwks', '/OIDC/authorize', '/%6fidc/token', '/.well-known/openid-configuration', '/.WELL-KNOWN/openid-configuration',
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
    public void The_welcome_tab_is_passed_to_the_live_page_as_it_came_and_an_over_long_one_is_dropped()
    {
        RunInNode(Page + """
            (() => {
              const told = [];
              const page = docked();
              tick(0);
              page.send(welcome(['theme'], { host: { name: 'HomePort', tab: '/#Ship2' } }));
              page.window.shipFrame.connect({ invokeMethodAsync: (method, origin, tab) => {
                if (method === 'HostWelcomed') { told.push([origin, tab]); } return Promise.resolve(); } });
              assert.deepStrictEqual(told, [['https://homepage.example.com', '/#Ship2']], 'the server normalizes and checks it');

              const told2 = [];
              const other = docked();
              tick(0);
              other.send(welcome(['theme'], { host: { name: 'HomePort', tab: '/' + 'x'.repeat(256) } }));
              other.window.shipFrame.connect({ invokeMethodAsync: (method, origin, tab) => {
                if (method === 'HostWelcomed') { told2.push([origin, tab]); } return Promise.resolve(); } });
              assert.deepStrictEqual(told2, [['https://homepage.example.com', null]]);
            })();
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
              const told = [];
              page.window.shipFrame.connect({ invokeMethodAsync: (method, query, origin) => {
                if (method === 'HostWelcomed') { told.push(query); return Promise.resolve(); }
                calls.push([method, query, origin]); return new Promise((resolve) => { answer = resolve; }); } });
              assert.deepStrictEqual(told, ['https://homepage.example.com'], 'the live page learns the welcomed host, for its audit trail');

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
            elements['[data-ship-frame-check]'] = { dataset: { shipFrameCheck: 'console', shipFramePage: '/me' } };
            page.changed();
            tick(50);
            assert.strictEqual(page.location.reloaded, 1, 'the browser checks the CSP again');
            page.changed();
            tick(50);
            assert.strictEqual(page.location.reloaded, 1, 'not again at once');
            tick(10000);
            page.changed();
            tick(50);
            assert.strictEqual(page.location.reloaded, 2, 'a portal that loads the button page again moments later isn\'t left on it');

            const later = {};
            const known = makePage({ elements: later, dataset: { shipDockHosts: '[]', shipConsoleOrigins: JSON.stringify(['https://console.example.com']) } });
            known.location.ancestorOrigins = ['https://homepage.example.com'];
            later['[data-ship-frame-check]'] = { dataset: { shipFrameCheck: 'console', shipFramePage: '/me' } };
            known.changed();
            tick(50);
            assert.strictEqual(known.location.reloaded, 0, 'a parent the browser names and that isn\'t allowed the console');
            """);
    }

    [Fact]
    public void The_offer_for_a_refused_admin_page_stays_put_when_the_browser_doesnt_say_who_the_parent_is()
    {
        RunInNode(Page + """
            // Firefox, with another paired host allowed the console: the offer page carries no frame check, so nothing loads.
            const page = makePage({ pathname: '/in-own-window', elements: {}, dataset: { shipDockHosts: '[]', shipConsoleOrigins: JSON.stringify(['https://console.example.com']) } });
            page.changed();
            tick(10000);
            assert.strictEqual(page.location.reloaded, 0);
            assert.strictEqual(page.location.replaced, undefined);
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

            const live = {};
            const late = docked({ pathname: '/dock/surface/account-profile', session: { 'ship-popup-finished': String(now - 5000) }, elements: live });
            const lateNotice = { hidden: true };
            live['a[data-ship-popup][href]'] = link;
            live['[data-ship-popup-cross-site]'] = lateNotice;
            late.changed();
            tick(50);
            assert.strictEqual(lateNotice.hidden, false, 'the live surface prompt sees the cross-site fallback too');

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
    public void Popup_completion_and_finished_reload_keep_validated_card_fragments()
    {
        RunInNode(Page + """
            const link = { dataset: { shipPopup: '/me', shipPopupKind: 'signin' } };
            const reload = { hidden: false };
            const frame = docked({ pathname: '/in-own-window', elements: { 'a[data-ship-popup]': link, '[data-ship-popup-reload]': reload } });
            const clickReload = () => {
              const target = Object.assign(new frame.context.Element(), { closest: (selector) => selector === '[data-ship-popup-reload]' ? reload : null });
              frame.docListeners.click.forEach((handler) => handler({ button: 0, target }));
            };
            for (const card of ['questions', 'authenticator', 'push']) {
              const path = `/dock/surface/account-security?view=1#${card}`;
              link.dataset.shipPopup = path;
              const sender = new BroadcastChannel('ship-dock-auth');
              sender.postMessage({ ship: 'popup-done', kind: 'signin' });
              sender.close();
              assert.strictEqual(frame.location.assigned, path, 'the channel keeps the card');
              frame.location.assigned = null;
              clickReload();
              assert.strictEqual(frame.location.assigned, path, 'Finished? Reload keeps the card');
              assert.notStrictEqual(frame.store.getItem('ship-popup-finished'), null);
            }
            for (const invalid of ['//evil.example/#questions', '/a/..//evil.example/#questions', '/me#bad fragment', '/me#bad\\fragment']) {
              link.dataset.shipPopup = invalid;
              clickReload();
              assert.strictEqual(frame.location.assigned, '/', 'invalid targets never navigate');
            }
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

    [Fact]
    public void Sign_in_with_Microsoft_in_a_frame_posts_into_a_small_window_and_the_frame_carries_on_when_it_says_so()
    {
        RunInNode(Page + """
            const elements = {};
            const page = docked({ pathname: '/signin', elements });
            const form = Object.assign(new page.context.Element(), {
              dataset: { shipPopup: '/me', shipPopupKind: 'signin' }, attributes: {},
              closest(selector) { return selector === 'form[data-ship-popup]' ? this : null; },
              setAttribute(name, value) { this.attributes[name] = value; } });
            const reload = { hidden: true };
            elements['form[data-ship-popup]'] = form;
            elements['[data-ship-popup-reload]'] = reload;
            page.docListeners.submit.forEach((handler) => handler({ target: form }));
            assert.deepStrictEqual(JSON.parse(JSON.stringify(page.window.opened)), [{ url: '', name: 'ship-popup', features: 'popup,width=520,height=760' }]);
            assert.strictEqual(form.attributes.target, 'ship-popup');
            assert.strictEqual(reload.hidden, false, 'Finished? Reload is available even when the popup cannot talk back');
            const target = Object.assign(new page.context.Element(), { closest: (selector) => selector === '[data-ship-popup-reload]' ? reload : null });
            page.docListeners.click.forEach((handler) => handler({ button: 0, target }));
            assert.strictEqual(page.location.assigned, '/me');
            assert.notStrictEqual(page.store.getItem('ship-popup-finished'), null);
            page.location.assigned = null;
            new BroadcastChannel('ship-dock-auth').postMessage({ ship: 'popup-done', kind: 'signin' });
            assert.strictEqual(page.location.assigned, '/me', 'where sign-in was meant to lead');
            """);
    }

    // A host allowed the account and password pages (homepage), and one that isn't (other).
    private const string AccountHosts = """
        const accountPage = (extra = {}) => makePage(Object.assign({}, extra, { dataset: Object.assign({
          shipDockHosts: JSON.stringify([
            { origin: 'https://homepage.example.com', capabilities: ['navigate', 'sections'] },
            { origin: 'https://other.example.com', capabilities: ['navigate', 'sections'] }]),
          shipConsoleOrigins: JSON.stringify(['https://homepage.example.com']),
          shipAccountOrigins: JSON.stringify(['https://homepage.example.com']),
          shipAccountConsoleOrigins: JSON.stringify(['https://homepage.example.com']),
          shipApp: JSON.stringify({ id: 'io.github.joshlove007.ship', name: 'SHIP', version: '1.0.0' }) }, extra.dataset || {}) }));
        const fromOther = { origin: 'https://other.example.com' };

        """;

    [Fact]
    public void A_host_allowed_the_account_pages_may_open_change_password_and_nothing_else_that_takes_a_password()
    {
        RunInNode(Page + AccountHosts + """
            const page = accountPage();
            const frame = page.window.shipFrame;
            assert.strictEqual(frame.refusesNavigation('/password', 'https://homepage.example.com'), false);
            assert.strictEqual(frame.refusesNavigation('/password', 'https://other.example.com'), true);
            assert.strictEqual(frame.refusesNavigation('/password'), true);
            for (const path of ['/signin', '/signin/code', '/set-password?token=x', '/register', '/forgot', '/connect/dock', '/auth/signout', '/password?do=x', '/admin/new/user', '/settings/Mail']) {
              assert.strictEqual(frame.refusesNavigation(path, 'https://homepage.example.com'), true, path);
            }

            tick(0);
            page.send(welcome(['navigate']));
            page.send({ dock: 1, type: 'dock:navigate', path: '/signin' });
            assert.strictEqual(page.location.assigned, null, 'sign-in stays refused');
            page.send({ dock: 1, type: 'dock:navigate', path: '/password' });
            assert.strictEqual(page.location.assigned, '/password');

            const other = accountPage();
            tick(0);
            other.send(welcome(['navigate']), fromOther);
            other.send({ dock: 1, type: 'dock:navigate', path: '/password' }, fromOther);
            assert.strictEqual(other.location.assigned, null, 'a host without the option keeps today\'s rule');
            """);
    }

    [Fact]
    public void A_host_where_everything_works_may_open_every_page_but_pairing_third_party_sign_in_sign_out_and_actions()
    {
        RunInNode(Page + AccountHosts + """
            const full = accountPage({ dataset: { shipFullAppOrigins: JSON.stringify(['https://homepage.example.com']) } }).window.shipFrame;
            const both = accountPage().window.shipFrame;
            const pages = ['/settings', '/settings/Dock', '/setup/wizard', '/admin/import', '/admin/computers/bitlocker', '/admin/new/user', '/admin/family',
              '/admin/objects/6f1c0d9e-6f0c-4a7e-9a59-1f2d6e8c9b11/delegate', '/admin/users/6f1c0d9e-6f0c-4a7e-9a59-1f2d6e8c9b11/copy'];
            for (const path of pages) {
              assert.strictEqual(full.refusesNavigation(path, 'https://homepage.example.com'), false, path);
              assert.strictEqual(full.refusesNavigation(path, 'https://other.example.com'), true, path);
              assert.strictEqual(both.refusesNavigation(path, 'https://homepage.example.com'), true, path);
            }
            for (const path of ['/signin', '/register', '/forgot', '/set-password', '/secure-account?t=x']) {
              assert.strictEqual(full.refusesNavigation(path, 'https://homepage.example.com'), false, path);
              assert.strictEqual(both.refusesNavigation(path, 'https://homepage.example.com'), true, path);
            }
            for (const path of ['/connect/dock', '/auth/signout', '/auth/entra/start', '/oidc/authorize', '/settings?do=x']) {
              assert.strictEqual(full.refusesNavigation(path, 'https://homepage.example.com'), true, path);
            }
            """);
    }

    [Fact]
    public void The_Wasnt_me_button_in_a_frame_waits_for_the_welcome_of_a_host_where_everything_works()
    {
        RunInNode(Page + AccountHosts + """
            const button = { disabled: false };
            const open = (dataset) => {
              const page = accountPage({ dataset });
              page.document.querySelectorAll = (selector) => selector === '[data-ship-full-app-only]' ? [button] : [];
              return page;
            };
            const full = { shipFullAppOrigins: JSON.stringify(['https://homepage.example.com']) };
            const page = open(full);
            tick(0);
            page.window.shipFrame.setHost(null);
            assert.strictEqual(button.disabled, true, 'held without a welcome');
            page.window.shipFrame.setHost('https://other.example.com', false);
            assert.strictEqual(button.disabled, true);
            page.window.shipFrame.setHost('https://homepage.example.com', false);
            assert.strictEqual(button.disabled, false);
            """);
    }

    [Fact]
    public void A_page_for_hosts_where_everything_works_loads_again_naming_the_welcomed_one()
    {
        RunInNode(Page + AccountHosts + """
            const page = accountPage({ pathname: '/secure-account', search: '?t=abc',
              dataset: { shipFullAppOrigins: JSON.stringify(['https://homepage.example.com', 'https://other.example.com']) },
              elements: { '[data-ship-frame-check]': { dataset: { shipFrameCheck: 'full-app' } } } });
            tick(0);
            assert.strictEqual(page.location.reloaded, 0, 'no host known yet');
            page.window.shipFrame.setHost('https://homepage.example.com', false);
            assert.strictEqual(page.location.reloaded, 1);
            assert.ok(page.document.cookie.startsWith('ship-frame-host=' + encodeURIComponent('https://homepage.example.com')));
            """);
    }

    [Fact]
    public void A_host_is_never_told_a_token_or_secret_in_an_address()
    {
        RunInNode(Page + """
            const frame = docked().window.shipFrame;
            const sent = {
              '/set-password#k7Qs': '/set-password',
              '/set-password?token=k7Qs': '/set-password',
              '/secure-account?t=abc&result=unavailable': '/secure-account',
              '/signin?returnUrl=%2Foidc%2Fauthorize%3Fstate%3Ds1%26id_token_hint%3Dj.w.t&ship_reauth=1&user=jane': '/signin',
              '/Sign%69n/code?returnUrl=%2Fme': '/Sign%69n/code',
              '/password?user=jane': '/password',
              '/connect/dock?state=s': '/connect/dock',
              '/oidc/authorize?code_challenge=c&state=s': '/oidc/authorize',
              '/auth/entra/callback?code=abc&state=s': '/auth/entra/callback',
              '/in-own-window?page=%2Fsecure-account%3Ft%3Dabc': '/secure-account',
              '/me?code=1&state=2&id_token_hint=x&ship_reauth=3&t=4&token=5&%63ode=6': '/me',
              '/people?q=ann&page=2&code=1': '/people?q=ann&page=2',
              '/settings/import?preview=abc': '/settings/import',
              '/admin/users/6f1c0d9e-6f0c-4a7e-9a59-1f2d6e8c9b11?tab=groups': '/admin/users/6f1c0d9e-6f0c-4a7e-9a59-1f2d6e8c9b11?tab=groups',
            };
            for (const [address, expected] of Object.entries(sent)) {
              assert.strictEqual(frame.hostPath(address.split('#')[0]), expected, address);
            }

            const page = docked({ pathname: '/secure-account', search: '?t=abc', hash: '#secret' });
            tick(0);
            page.send(welcome(['navigate']));
            assert.deepStrictEqual(ofType(page, 'dock:location').map((m) => m.data.path), ['/secure-account']);
            assert.ok(!JSON.stringify(page.posted).includes('abc') && !JSON.stringify(page.posted).includes('secret'));
            """);
    }

    [Fact]
    public void A_password_page_offered_in_its_own_window_loads_itself_here_once_the_welcome_names_a_host_allowed_it()
    {
        RunInNode(Page + AccountHosts + """
            const check = { '[data-ship-frame-check]': { dataset: { shipFrameCheck: 'account', shipFramePage: '/password' } } };
            const page = accountPage({ pathname: '/in-own-window', search: '?page=%2Fpassword', elements: check, dataset: { shipFrameDeciding: '1' } });
            const root = page.document.documentElement.dataset;
            assert.ok(page.document.cookie.startsWith('ship-frame-host=; Path=/; Max-Age=0'), 'no host known yet: no hint');
            assert.strictEqual(root.shipFrameDeciding, '1', 'the offer stays hidden while the host isn\'t known');
            tick(0);
            page.send(welcome(['sections']));
            assert.strictEqual(page.document.cookie, 'ship-frame-host=https%3A%2F%2Fhomepage.example.com; Path=/; SameSite=Strict');
            const secure = accountPage({ pathname: '/in-own-window', elements: check });
            secure.location.protocol = 'https:';
            tick(0);
            secure.send(welcome(['sections']));
            assert.strictEqual(secure.document.cookie, '__Host-ship-frame-host=https%3A%2F%2Fhomepage.example.com; Path=/; SameSite=Strict; Secure', 'over https only this exact host can set it');
            assert.strictEqual(secure.location.replaced, '/password');
            assert.strictEqual(page.location.replaced, '/password', 'the page itself, in place of the button page');
            assert.strictEqual(root.shipFrameDeciding, '1');
            assert.strictEqual(root.shipDocked, '1', 'part of the portal: its own ways out go');

            const other = accountPage({ pathname: '/in-own-window', search: '?page=%2Fpassword', elements: check, dataset: { shipFrameDeciding: '1' } });
            tick(0);
            other.send(welcome(['sections']), fromOther);
            assert.strictEqual(other.location.replaced, undefined, 'a host without the option gets the button, as before');
            assert.strictEqual(other.document.documentElement.dataset.shipFrameDeciding, undefined, 'and sees it at once');
            assert.strictEqual(other.document.documentElement.dataset.shipDocked, undefined);
            assert.strictEqual(other.document.cookie, 'ship-frame-host=https%3A%2F%2Fother.example.com; Path=/; SameSite=Strict');

            // A set-password link's token is in the fragment, and goes along.
            const linked = accountPage({ pathname: '/in-own-window', search: '?page=%2Fset-password', hash: '#t=abc',
              elements: { '[data-ship-frame-check]': { dataset: { shipFrameCheck: 'account', shipFramePage: '/set-password' } } } });
            tick(0);
            linked.send(welcome(['sections']));
            assert.strictEqual(linked.location.replaced, '/set-password#t=abc');

            // Firefox without a welcome: the host isn't known, so a password page never loads on a guess.
            const unknown = accountPage({ pathname: '/in-own-window', elements: check });
            tick(5000);
            assert.strictEqual(unknown.location.replaced, undefined);
            assert.strictEqual(unknown.location.reloaded, 0);

            // Nested under another page: the hint would shut that page out, so there is none, and the button stays.
            const nested = accountPage({ pathname: '/in-own-window', elements: check, top: {} });
            tick(0);
            nested.send(welcome(['sections']));
            assert.ok(nested.document.cookie.startsWith('ship-frame-host=; Path=/; Max-Age=0'));
            assert.strictEqual(nested.location.replaced, undefined);

            // Without storage or cookies the page would come straight back to the button page: it stays there instead.
            const noStorage = accountPage({ pathname: '/in-own-window', elements: check });
            noStorage.window.sessionStorage = null;
            tick(0);
            noStorage.send(welcome(['sections']));
            assert.strictEqual(noStorage.location.replaced, undefined);
            const noCookies = accountPage({ pathname: '/in-own-window', elements: check, dataset: { shipFrameDeciding: '1' } });
            Object.defineProperty(noCookies.document, 'cookie', { get: () => '', set: () => {} });
            tick(0);
            noCookies.send(welcome(['sections']));
            assert.strictEqual(noCookies.location.replaced, undefined);
            assert.strictEqual(noCookies.document.documentElement.dataset.shipFrameDeciding, undefined, 'the button shows at once');
            """);
    }

    // click-guard.js in a framed page: one guarded button, the browser's IntersectionObserver, focus, and the tab's visibility.
    private const string GuardPage = """
        const fs = require('fs');
        const vm = require('vm');
        const assert = require('assert');
        const dir = process.argv[2];
        let now = 0;

        const makeGuard = ({ framed = true, v2 = true, observer = true, signedIn = 'true', bridge = true, guards = null, height = 460 } = {}) => {
          const listeners = {};
          const observers = [];
          const clicked = [];
          class Element {
            constructor(guard, dataset = {}) { this.guard = guard; this.dataset = dataset; this.attributes = {}; this.style = {}; this.hidden = false; this.textContent = ''; }
            matches(selector) { return selector === '[data-guard]' ? !!this.guard : selector === '[data-guard-region]' ? this.dataset.guardRegion !== undefined : false; }
            closest(selector) { for (let node = this; node; node = node.parentElement) { if (node.matches && node.matches(selector)) { return node; } } return null; }
            querySelectorAll() { return this.buttons || []; }
            blur() { if (document.activeElement === this) { document.activeElement = null; } }
            getBoundingClientRect() {
              // The note is 160 by 32; a button is where its box says.
              const [left, top, width, height] = this.box || [0, 0, 160, 32];
              return { left, top, width, height, right: left + width, bottom: top + height };
            }
            setAttribute(name, value) { this.attributes[name] = value; }
            // What the page's own repeat of the click does: an untrusted click through the same listeners.
            click() { clicked.push(this); dispatch(this, false); }
          }
          const button = new Element(true, { guard: 'reset' });
          const proof = new Element(true, { guard: 'password', guardProof: '' });
          const other = new Element(false);
          button.box = [20, 64, 90, 36];
          proof.box = [300, 64, 90, 36];
          const appended = [];
          const document = {
            documentElement: { dataset: framed ? { shipEmbed: 'framed' } : {} },
            visibilityState: 'visible',
            focused: true,
            hasFocus() { return this.focused; },
            querySelectorAll: (selector) => selector === '[data-guard]' ? (guards || [button, proof]) : [],
            querySelector: (selector) => selector === '[data-ship-framed-bar]' ? { dataset: { shipSignedIn: signedIn } }
              : (prepended.find((node) => selector === `button[data-ship-no-default="${node.attributes['data-ship-no-default']}"]`) || null),
            addEventListener: (type, handler) => { (listeners['doc:' + type] ||= []).push(handler); },
            createElement: () => new Element(false),
            body: { append: (node) => appended.push(node), prepend: (node) => prepended.push(node) },
          };
          const prepended = [];
          const window = { innerWidth: 700, innerHeight: height, addEventListener: (type, handler, capture) => { (listeners[type] ||= []).push({ handler, capture }); } };
          window.top = framed ? {} : window;
          window.self = window;
          class IntersectionObserver {
            constructor(callback, options) { this.callback = callback; this.options = options; this.targets = []; observers.push(this); }
            observe(target) { this.targets.push(target); }
            unobserve(target) { this.targets.splice(this.targets.indexOf(target), 1); }
          }
          const mutations = [];
          class MutationObserver { constructor(callback) { mutations.push(callback); } observe() {} }
          const context = {
            window, document, Element, MutationObserver, Date: { now: () => now }, Math, WeakMap, WeakSet, Promise,
            setTimeout: () => 0, clearTimeout: () => {},
          };
          if (observer) { context.IntersectionObserver = IntersectionObserver; }
          if (observer && v2) { context.IntersectionObserverEntry = class { get isVisible() { return false; } }; }
          const stepUps = [];
          let answer = true;
          const passes = [];
          window.shipFrame = { stepUp: () => { stepUps.push(now); return Promise.resolve(answer); } };
          if (bridge) { window.shipFrame.guardPassed = (visible, spared) => { passes.push([visible, spared]); return true; }; }
          vm.createContext(context);
          vm.runInContext(fs.readFileSync(`${dir}/click-guard.js`, 'utf8'), context);
          const fire = (type, event) => (listeners['doc:' + type] || []).forEach((handler) => handler(event));
          // The pointer arrives over a guarded button, or the focus moves to it, now.
          let lastHover = null;
          const hover = (target) => { lastHover = target; fire('pointerover', { target }); };
          const leave = (target, to = null) => { lastHover = to; fire('pointerout', { target, relatedTarget: to }); };
          const focus = (target) => fire('focusin', { target });
          // By default a mouse click with the pointer resting on the button long since, so other rules can be seen alone.
          const rest = (target) => { if (lastHover !== target) { const was = now; now -= 60000; hover(target); now = was; } };
          const dispatch = (target, trusted, kind = 'mouse') => {
            const event = { target, isTrusted: trusted, prevented: false, stopped: false,
              detail: kind === 'keyboard' ? 0 : 1, pointerType: kind === 'keyboard' ? '' : kind,
              preventDefault() { this.prevented = true; }, stopImmediatePropagation() { this.stopped = true; } };
            (listeners.click || []).forEach(({ handler }) => handler(event));
            return !(event.prevented || event.stopped);
          };
          let resting = true;
          const click = (target = button, trusted = true, kind = 'mouse') => {
            if (resting && kind === 'mouse' && target && target.guard) { rest(target); }
            return dispatch(target, trusted, kind);
          };
          // The browser's reading of every observed element (or of those given).
          const seen = (entry, only = null) => observers.forEach((o) => o.callback((only || o.targets).map((target) => Object.assign({ target }, entry))));
          const tab = (state) => { document.visibilityState = state; (listeners['doc:visibilitychange'] || []).forEach((handler) => handler()); };
          const mutate = () => mutations.forEach((callback) => callback([]));
          return { click, seen, tab, button, other, proof, document, observers, listeners, appended, stepUps, clicked, passes, prepended, mutate, window,
            hover, leave, focus, Element, realPointer: () => { resting = false; },
            answer: (value) => { answer = value; }, note: () => appended[0] };
        };

        """;

    [Fact]
    public void A_guarded_click_in_a_frame_needs_a_person_focus_and_half_a_second_of_the_button_in_plain_sight()
    {
        RunInNode(GuardPage + """
            now = 0;
            const page = makeGuard();
            assert.strictEqual(JSON.stringify(page.observers[0].options), JSON.stringify({ trackVisibility: true, delay: 100, threshold: [0, 0.99, 1] }));
            assert.ok(page.observers[0].targets.length === 2 && page.observers[0].targets[0] === page.button);
            assert.ok(page.listeners.click[0].capture, 'before Blazor, in the capturing phase');

            assert.strictEqual(page.click(), false, 'not yet seen');
            const note = page.note();
            assert.strictEqual(note.textContent, 'Click again to confirm');
            assert.strictEqual(note.attributes.role, 'status');
            assert.strictEqual(note.attributes['aria-live'], 'polite');
            assert.strictEqual(note.className, 'ship-guard-note');
            assert.strictEqual(note.hidden, false);

            page.seen({ isVisible: true, isIntersecting: true, intersectionRatio: 1 });
            now = 400;
            assert.strictEqual(page.click(), false, 'shown for less than half a second');
            now = 500;
            assert.strictEqual(page.click(), true, 'the second click, once it has been in sight long enough');
            assert.strictEqual(note.hidden, true);
            assert.strictEqual(page.click(page.button, false), false, 'a click a script made');
            page.document.focused = false;
            assert.strictEqual(page.click(), false, 'the page doesn\'t have the focus');
            page.document.focused = true;
            assert.strictEqual(page.click(page.other), true, 'buttons without data-guard are left alone');

            // Clipped by the portal to part of the button: blocked however long it stays that way, even when nothing covers it.
            page.seen({ isVisible: true, isIntersecting: true, intersectionRatio: 0.01 });
            now = 3000;
            assert.strictEqual(page.click(), false, 'a sliver of the button');
            page.seen({ isVisible: true, isIntersecting: true, intersectionRatio: 0.98 });
            now = 4000;
            assert.strictEqual(page.click(), false, 'most of it is still not all of it');
            page.seen({ isVisible: true, isIntersecting: true, intersectionRatio: 0.995 });
            now = 4499;
            assert.strictEqual(page.click(), false, 'and the half second starts when it\'s whole');
            now = 4500;
            assert.strictEqual(page.click(), true, 'sub-pixel rounding still counts as whole');

            // Covered by the portal (or faded, or transformed): blocked however long it stays that way.
            page.seen({ isVisible: false, isIntersecting: true, intersectionRatio: 1 });
            now = 5000;
            assert.strictEqual(page.click(), false);
            page.seen({ isVisible: true, isIntersecting: true, intersectionRatio: 1 });
            now = 5499;
            assert.strictEqual(page.click(), false);
            now = 5500;
            assert.strictEqual(page.click(), true);

            // The tab hidden and shown again counts afresh.
            page.tab('hidden');
            now = 6000;
            assert.strictEqual(page.click(), false);
            page.tab('visible');
            now = 6400;
            assert.strictEqual(page.click(), false, 'the page was just shown');
            now = 6500;
            assert.strictEqual(page.click(), true);
            """);
    }

    [Fact]
    public void The_note_stays_clear_of_every_guarded_button_and_a_refused_one_is_looked_at_again()
    {
        RunInNode(GuardPage + """
            const page = makeGuard();
            const observed = page.observers[0].targets;
            const clearOfButtons = () => {
              const n = { left: parseInt(page.note().style.left, 10), top: parseInt(page.note().style.top, 10) };
              [page.button, page.proof].forEach((button) => {
                const b = button.getBoundingClientRect();
                assert.ok(n.left + 160 <= b.left - 24 || n.left >= b.right + 24 || n.top + 32 <= b.top - 24 || n.top >= b.bottom + 24,
                  `the note at ${n.left},${n.top} is on or next to a guarded button`);
              });
              return n;
            };

            now = 0;
            page.seen({ isVisible: true, isIntersecting: true, intersectionRatio: 1 });
            now = 500;
            page.document.focused = false;
            const looked = observed.slice();
            assert.strictEqual(page.click(), false);
            assert.deepStrictEqual(clearOfButtons(), { left: 20, top: 124 }, 'below, past the reach of its shadow');
            assert.deepStrictEqual(observed, looked, 'counted as visible already: nothing to look at again');
            page.document.focused = true;
            assert.strictEqual(page.click(), true, 'the second click');

            // Another button just below: the note goes elsewhere.
            page.proof.box = [20, 130, 90, 36];
            page.document.focused = false;
            page.click();
            clearOfButtons();
            page.document.focused = true;
            // Nowhere clear: out of sight, still announced.
            page.proof.box = [0, 0, 700, 460];
            page.click(page.button, false);
            assert.strictEqual(page.note().style.top, '-9999px');
            assert.strictEqual(page.note().textContent, 'Click again to confirm');

            // Covered, then uncovered without the browser saying so: the refused click asks again, and only the answer counts.
            page.seen({ isVisible: false, isIntersecting: true, intersectionRatio: 1 });
            let asked = 0;
            const observe = page.observers[0].observe.bind(page.observers[0]);
            page.observers[0].observe = (target) => { asked++; observe(target); };
            now = 1000;
            assert.strictEqual(page.click(), false);
            assert.strictEqual(asked, 1);
            (page.listeners.focus || []).forEach(({ handler }) => handler());
            assert.strictEqual(asked, 3, 'both buttons again when the frame gets the focus');
            (page.listeners['doc:pointerover'] || []).forEach((handler) => handler({ target: page.button }));
            assert.strictEqual(asked, 4, 'and the one the pointer reaches');
            assert.strictEqual(observed.length, 2);
            assert.strictEqual(page.click(), false, 'asking is not an answer');
            page.seen({ isVisible: true, isIntersecting: true, intersectionRatio: 1 });
            now = 1500;
            assert.strictEqual(page.click(), true);

            // Scrolling would slide the buttons under the note: it goes.
            page.click(page.button, false);
            page.listeners['doc:scroll'].forEach((handler) => handler());
            assert.strictEqual(page.note().hidden, true);
            """);
    }

    [Fact]
    public void A_guarded_click_needs_half_a_second_of_the_pointer_over_it_or_the_focus_on_it()
    {
        RunInNode(GuardPage + """
            now = 0;
            const page = makeGuard();
            page.realPointer();
            page.seen({ isVisible: true, isIntersecting: true, intersectionRatio: 1 });
            now = 1000;
            page.hover(page.button);
            now = 1499;
            assert.strictEqual(page.click(), false, 'the pointer only just arrived');
            now = 1500;
            assert.strictEqual(page.click(), true, 'half a second over the button');

            // Leaving starts it over; moving within the button doesn't.
            page.leave(page.button, page.other);
            page.hover(page.button);
            now = 1700;
            assert.strictEqual(page.click(), false);
            page.leave(page.button, page.button);
            now = 2000;
            assert.strictEqual(page.click(), true);
            page.hover(page.proof);
            now = 2400;
            assert.strictEqual(page.click(page.proof), false, 'over the other button for less than half a second');

            // The keyboard: half a second of focus, and the pointer resting there doesn't count for it.
            page.hover(page.button);
            now = 5000;
            page.focus(page.button);
            now = 5499;
            assert.strictEqual(page.click(page.button, true, 'keyboard'), false, 'focused only just now');
            now = 5500;
            assert.strictEqual(page.click(page.button, true, 'keyboard'), true);
            page.focus(page.proof);
            assert.strictEqual(page.click(page.button, true, 'keyboard'), false, 'the focus moved away');

            // A touch tap can't hover (a residual risk the spec names): the other rules still hold.
            assert.strictEqual(page.click(page.proof, true, 'touch'), true);
            assert.strictEqual(page.click(page.proof, false, 'touch'), false);
            """);
    }

    [Fact]
    public void A_click_the_guard_lets_through_tells_the_server_and_without_a_live_page_none_goes_through()
    {
        RunInNode(GuardPage + """
            (async () => {
              now = 0;
              const page = makeGuard();
              page.seen({ isVisible: true, isIntersecting: true, intersectionRatio: 1 });
              now = 500;
              assert.strictEqual(page.click(page.button, false), false, 'refused: a script made it');
              assert.deepStrictEqual(page.passes, [], 'a refused click tells the server nothing');
              now = 1000;
              assert.strictEqual(page.click(), true);
              assert.strictEqual(page.click(page.proof), true);
              assert.deepStrictEqual(page.passes, [[true, false], [true, true]], 'one pass per click, v2 proved it visible');

              now = 0;
              const v1 = makeGuard({ v2: false });
              v1.seen({ isIntersecting: true, intersectionRatio: 1 });
              now = 500;
              assert.strictEqual(v1.click(), false);
              assert.deepStrictEqual(v1.passes, [], 'nothing until the step-up');
              await new Promise((resolve) => setImmediate(resolve));
              assert.deepStrictEqual(v1.passes, [[false, false]], 'after it, for the one repeat of the click');
              assert.strictEqual(v1.clicked.length, 1);
              assert.strictEqual(v1.click(v1.proof), true);
              assert.deepStrictEqual(v1.passes[1], [false, true], 'spared the step-up, and the server is told so');

              now = 0;
              const dead = makeGuard({ bridge: false });
              dead.seen({ isVisible: true, isIntersecting: true, intersectionRatio: 1 });
              now = 500;
              assert.strictEqual(dead.click(), false, 'no live page to take the pass: the click waits');
              assert.strictEqual(dead.note().textContent, 'Try again in a moment');
              // A proof form posted as plain HTML to its own endpoint (/signin/setup, /secure-account) has no circuit to
              // tell; its endpoint checks the code or token it carries. A form Blazor handles still needs the live page.
              const blazorForm = { getAttribute: (name) => (name === 'method' ? null : null) };
              dead.proof.form = blazorForm;
              assert.strictEqual(dead.click(dead.proof), false, 'a Blazor form: waits for the live page');
              dead.proof.form = { getAttribute: (name) => ({ method: 'post', action: '/signin/setup' })[name] || null };
              now = 1000;
              assert.strictEqual(dead.click(dead.proof), true, 'a plain post form with its own proof goes through');
              assert.deepStrictEqual(dead.passes, [], 'and nothing is sent to a circuit');
              dead.button.form = dead.proof.form;
              now = 1500;
              assert.strictEqual(dead.click(), false, 'a button without its own proof in such a form still waits');
              console.log('passed');
            })().catch((error) => { console.error(error); process.exit(1); });
            """, reportsItself: true);
    }

    [Fact]
    public void The_guard_watches_the_button_with_the_words_that_explain_it_and_no_guarded_button_is_a_default_or_autofocused()
    {
        RunInNode(GuardPage + """
            now = 0;
            // A card: a heading saying who, a sentence saying what, and the button.
            const build = (Element, cardHeight) => {
              const card = new Element(false);
              const heading = new Element(false);
              const button = new Element(true, { guard: 'reset' });
              const cancel = new Element(false);
              heading.textContent = 'Alex Smith';
              button.textContent = 'Reset password';
              cancel.textContent = 'Cancel';
              card.textContent = 'Alex Smith Reset password Cancel';
              card.buttons = [button, cancel];
              card.box = [0, 0, 600, cardHeight];
              heading.parentElement = card;
              button.parentElement = card;
              cancel.parentElement = card;
              button.previousElementSibling = heading;
              button.box = [20, cardHeight - 50, 120, 36];
              heading.box = [20, cardHeight - 100, 200, 24];
              return { card, heading, button };
            };

            const small = makeGuard({ guards: [] });
            const fitting = build(small.Element, 200);
            small.document.querySelectorAll = (selector) => selector === '[data-guard]' ? [fitting.button] : [];
            small.click(fitting.button);
            assert.deepStrictEqual(small.observers[0].targets, [fitting.button, fitting.card], 'the button, and the card and words, not the button alone');
            small.seen({ isVisible: true, isIntersecting: true, intersectionRatio: 1 });
            now = 500;
            assert.strictEqual(small.click(fitting.button), true);
            small.seen({ isVisible: true, isIntersecting: true, intersectionRatio: 0.9 });
            now = 2000;
            let scrolled = null;
            fitting.card.scrollIntoView = (options) => { scrolled = options; };
            assert.strictEqual(small.click(fitting.button), false, 'the explanation clipped away, the button still in view');
            assert.strictEqual(JSON.stringify(scrolled), '{"block":"nearest","inline":"nearest","behavior":"instant"}', 'a held click brings the whole card into view');
            const shown = small.note();
            assert.ok(parseInt(shown.style.top, 10) >= 200 + 24 || parseInt(shown.style.top, 10) + 32 <= -24,
              `the note (top ${shown.style.top}) stays off the card, or the browser would count the card as covered`);
            small.listeners['doc:scroll'].forEach((handler) => handler());
            assert.strictEqual(shown.hidden, false, 'the scroll that brought the card into view leaves the note up');
            now = 2400;
            small.listeners['doc:scroll'].forEach((handler) => handler());
            assert.strictEqual(shown.hidden, true, 'a later scroll takes it away');

            // A wrapper with no box (a dialog's focus trap, display: contents) holds the words but is never in view: the card.
            const wrapped = makeGuard({ guards: [] });
            const dialog = build(wrapped.Element, 200);
            const trap = new wrapped.Element(false);
            trap.textContent = dialog.card.textContent;
            trap.buttons = dialog.card.buttons;
            trap.box = [0, 0, 0, 0];
            trap.parentElement = dialog.card;
            dialog.button.parentElement = trap;
            wrapped.document.querySelectorAll = (selector) => selector === '[data-guard]' ? [dialog.button] : [];
            wrapped.click(dialog.button);
            assert.deepStrictEqual(wrapped.observers[0].targets, [dialog.button, dialog.card], 'past the boxless wrapper to the card');

            // A card taller than the frame can never be wholly in view: the button and the nearest words before it.
            now = 0;
            const tall = makeGuard({ guards: [], height: 460 });
            const big = build(tall.Element, 900);
            tall.document.querySelectorAll = (selector) => selector === '[data-guard]' ? [big.button] : [];
            tall.click(big.button);
            assert.deepStrictEqual(tall.observers[0].targets, [big.button, big.heading]);
            tall.seen({ isVisible: true, isIntersecting: true, intersectionRatio: 1 }, [big.button]);
            tall.seen({ isVisible: false, isIntersecting: true, intersectionRatio: 1 }, [big.heading]);
            now = 500;
            assert.strictEqual(tall.click(big.button), false, 'the words are covered');
            tall.seen({ isVisible: true, isIntersecting: true, intersectionRatio: 1 }, [big.heading]);
            now = 999;
            assert.strictEqual(tall.click(big.button), false, 'and only just uncovered');
            now = 1000;
            assert.strictEqual(tall.click(big.button), true);

            // Security questions in a short frame (SecurityQuestionsCard qPage): Save's nearest sibling is Cancel, which
            // explains nothing. The words are the last answer's help above the buttons, never the Cancel button.
            now = 0;
            const qPage = makeGuard({ guards: [], height: 460 });
            const E = qPage.Element;
            const questionsForm = new E(false);
            const qHelp = new E(false);
            const qActions = new E(false);
            const qCancel = new E(false);
            const qSave = new E(true, { guard: 'questions' });
            qCancel.tagName = 'BUTTON';
            qSave.tagName = 'BUTTON';
            qHelp.textContent = 'At least 4 characters';
            qCancel.textContent = 'Cancel';
            qSave.textContent = 'Save questions';
            qActions.textContent = 'Cancel Save questions';
            qActions.buttons = [qCancel, qSave];
            questionsForm.textContent = 'Choose 3 questions At least 4 characters Cancel Save questions';
            questionsForm.buttons = [qCancel, qSave];
            questionsForm.box = [0, 0, 600, 660];
            [qCancel, qSave].forEach((button) => { button.parentElement = qActions; });
            qSave.previousElementSibling = qCancel;
            qActions.parentElement = questionsForm;
            qHelp.parentElement = questionsForm;
            qActions.previousElementSibling = qHelp;
            qSave.box = [400, 620, 140, 36];
            qHelp.box = [20, 560, 300, 20];
            qPage.document.querySelectorAll = (selector) => selector === '[data-guard]' ? [qSave] : [];
            qPage.click(qSave);
            assert.deepStrictEqual(qPage.observers[0].targets, [qSave, qHelp], 'Save and the help above it, not Cancel');

            // The real layout of SecurityQuestionsCard in a short frame: the form holds a stack of three questions, then the
            // actions row (Cancel, Save). The whole stack can't be in view with Save; the last question, nearest Save, can.
            now = 0;
            const real = makeGuard({ guards: [], height: 460 });
            const R = real.Element;
            const realNode = (text, box, children = []) => {
              const element = new R(false);
              element.textContent = text;
              element.box = box;
              element.children = children;
              children.forEach((child) => { child.parentElement = element; });
              children.forEach((child, index) => { child.previousElementSibling = children[index - 1] || null; });
              return element;
            };
            const realQuestion = (n, top) => realNode(`Question ${n} What was the name of your first pet? Answer ${n} At least 4 characters`, [40, top, 560, 190], [
              realNode(`Question ${n} What was the name of your first pet?`, [40, top, 560, 56]),
              realNode(`Answer ${n} At least 4 characters`, [40, top + 76, 560, 80]),
            ]);
            const realQuestions = [realQuestion(1, -200), realQuestion(2, 10), realQuestion(3, 220)];
            const realStack = realNode(realQuestions.map((q) => q.textContent).join(' '), [40, -200, 560, 610], realQuestions);
            const realCancel = new R(false);
            const realSave = new R(true, { guard: 'realQuestions' });
            realCancel.tagName = 'BUTTON';
            realSave.tagName = 'BUTTON';
            realCancel.textContent = 'Cancel';
            realSave.textContent = 'Save realQuestions';
            realCancel.box = [320, 430, 80, 36];
            realSave.box = [420, 430, 140, 36];
            const realRow = realNode('Cancel Save realQuestions', [40, 430, 560, 36], [realCancel, realSave]);
            realRow.buttons = [realCancel, realSave];
            const realForm = realNode(`${realStack.textContent} Cancel Save realQuestions`, [40, -200, 560, 666], [realStack, realRow]);
            realForm.buttons = [realCancel, realSave];
            real.document.querySelectorAll = (selector) => selector === '[data-guard]' ? [realSave] : [];
            real.click(realSave);
            assert.deepStrictEqual(real.observers[0].targets, [realSave, realQuestions[2]], 'Save and the last question, not the whole stack');
            real.seen({ isVisible: true, isIntersecting: true, intersectionRatio: 1 });
            now = 500;
            assert.strictEqual(real.click(realSave), true, 'so it can go through in a short frame');

            // A button and card gone from the page are dropped and forgotten: put back, they start their half second over.
            now = 0;
            const removed = makeGuard({ guards: [] });
            const goneCard = build(removed.Element, 200);
            removed.document.querySelectorAll = (selector) => selector === '[data-guard]' ? [goneCard.button] : [];
            removed.click(goneCard.button);
            removed.seen({ isVisible: true, isIntersecting: true, intersectionRatio: 1 });
            goneCard.button.isConnected = false;
            goneCard.card.isConnected = false;
            removed.document.querySelectorAll = () => [];
            removed.mutate();
            assert.strictEqual(removed.observers[0].targets.length, 0, 'unobserved');
            goneCard.button.isConnected = true;
            goneCard.card.isConnected = true;
            removed.document.querySelectorAll = (selector) => selector === '[data-guard]' ? [goneCard.button] : [];
            now = 2000;
            assert.strictEqual(removed.click(goneCard.button), false, 'back in the page: not seen yet');
            assert.strictEqual(removed.observers[0].targets.length, 2);

            // A card that names who it acts on, in a frame too small for even the button and that line: held, pointing to
            // SHIP's own window, never some other words instead.
            now = 0;
            const tiny = makeGuard({ guards: [], height: 120 });
            const crampedCard = build(tiny.Element, 900);
            const farName = new tiny.Element(false);
            farName.textContent = 'alex.smith@example.com';
            farName.parentElement = crampedCard.card;
            farName.box = [20, 20, 240, 20];
            crampedCard.card.dataset.guardRegion = '';
            crampedCard.card.querySelector = (selector) => selector === '[data-guard-identity]' ? farName : null;
            tiny.document.querySelectorAll = (selector) => selector === '[data-guard]' ? [crampedCard.button] : [];
            tiny.click(crampedCard.button);
            tiny.seen({ isVisible: true, isIntersecting: true, intersectionRatio: 1 });
            now = 5000;
            assert.strictEqual(tiny.click(crampedCard.button), false, 'held however long');
            assert.ok(tiny.note().textContent.includes('its own window'));

            // The frame grows until the whole card fits: no longer held, but the card has its own half second from then.
            tiny.window.innerHeight = 1200;
            now = 6000;
            assert.strictEqual(tiny.click(crampedCard.button), false, 'the card has only just become the region');
            assert.ok(tiny.observers[0].targets.includes(crampedCard.card));
            tiny.seen({ isVisible: true, isIntersecting: true, intersectionRatio: 1 }, [crampedCard.card]);
            now = 6499;
            assert.strictEqual(tiny.click(crampedCard.button), false, 'in view for less than half a second');
            now = 6500;
            assert.strictEqual(tiny.click(crampedCard.button), true, 'fits now, and seen long enough');

            // A card with wrapped buttons starts cramped in a 180 px frame; the host grows the frame to 400 px. The resize
            // measures it again at once, so the first click half a second after the card is seen goes through.
            now = 0;
            const growing = makeGuard({ guards: [], height: 180 });
            const grownCard = build(growing.Element, 300);
            const upn = new growing.Element(false);
            upn.textContent = 'alex.smith@example.com';
            upn.parentElement = grownCard.card;
            upn.box = [20, 20, 240, 20];
            grownCard.card.dataset.guardRegion = '';
            grownCard.card.querySelector = (selector) => selector === '[data-guard-identity]' ? upn : null;
            growing.document.querySelectorAll = (selector) => selector === '[data-guard]' ? [grownCard.button] : [];
            growing.mutate();
            assert.ok(!growing.observers[0].targets.includes(grownCard.card), 'too tall at 180 px');
            growing.window.innerHeight = 400;
            now = 1000;
            for (const { handler } of growing.listeners.resize) {
              handler();
            }
            assert.ok(growing.observers[0].targets.includes(grownCard.card), 'measured again on resize');
            growing.seen({ isVisible: true, isIntersecting: true, intersectionRatio: 1 });
            now = 1500;
            assert.strictEqual(growing.click(grownCard.button), true, 'the first click after half a second');

            // A row of only actions (buttons and a link, as MudButton with Href renders) explains nothing: the card around it.
            now = 0;
            const actionsOnly = makeGuard({ guards: [] });
            const lockout = build(actionsOnly.Element, 200);
            const actionRow = new actionsOnly.Element(false);
            const findLink = new actionsOnly.Element(false);
            findLink.tagName = 'A';
            findLink.textContent = 'Find where the lockouts come from';
            actionRow.textContent = '  Reset password   Find where the lockouts come from  ';
            actionRow.buttons = [lockout.button, findLink];
            actionRow.box = [0, 140, 600, 40];
            actionRow.parentElement = lockout.card;
            lockout.button.parentElement = actionRow;
            findLink.parentElement = actionRow;
            actionsOnly.document.querySelectorAll = (selector) => selector === '[data-guard]' ? [lockout.button] : [];
            actionsOnly.click(lockout.button);
            assert.deepStrictEqual(actionsOnly.observers[0].targets, [lockout.button, lockout.card], 'not the row of actions');

            // A button rendered into a card that's been in view a while needs its own half second, a touch included.
            now = 0;
            const grown = makeGuard({ guards: [] });
            const seenCard = build(grown.Element, 200);
            grown.document.querySelectorAll = (selector) => selector === '[data-guard]' ? [seenCard.button] : [];
            grown.click(seenCard.button);
            grown.seen({ isVisible: true, isIntersecting: true, intersectionRatio: 1 });
            now = 1000;
            const lateButton = new grown.Element(true, { guard: 'account' });
            lateButton.tagName = 'BUTTON';
            lateButton.textContent = 'Unlock';
            lateButton.parentElement = seenCard.card;
            lateButton.box = [160, 150, 100, 36];
            seenCard.card.buttons = [lateButton, ...seenCard.card.buttons];
            grown.document.querySelectorAll = (selector) => selector === '[data-guard]' ? [seenCard.button, lateButton] : [];
            assert.strictEqual(grown.click(lateButton, true, 'touch'), false, 'just rendered');
            grown.seen({ isVisible: true, isIntersecting: true, intersectionRatio: 1 }, [lateButton]);
            now = 1499;
            assert.strictEqual(grown.click(lateButton, true, 'touch'), false, 'in view for less than half a second');
            now = 1500;
            assert.strictEqual(grown.click(lateButton, true, 'touch'), true, 'its own half second');

            // A region the page marks wins when it fits in the frame.
            now = 0;
            const marked = makeGuard({ guards: [] });
            const row = build(marked.Element, 300);
            row.card.dataset.guardRegion = '';
            marked.document.querySelectorAll = (selector) => selector === '[data-guard]' ? [row.button] : [];
            marked.click(row.button);
            assert.deepStrictEqual(marked.observers[0].targets, [row.button, row.card]);

            // In a frame shorter than the card: the button with the card's sign-in name line, so it can still go through.
            now = 0;
            const shortFrame = makeGuard({ guards: [] });
            const tallCard = build(shortFrame.Element, 900);
            const nameLine = new shortFrame.Element(false);
            nameLine.textContent = 'alex.smith@example.com';
            nameLine.parentElement = tallCard.card;
            nameLine.box = [20, 760, 240, 20];
            tallCard.card.dataset.guardRegion = '';
            tallCard.card.querySelector = (selector) => selector === '[data-guard-identity]' ? nameLine : null;
            shortFrame.document.querySelectorAll = (selector) => selector === '[data-guard]' ? [tallCard.button] : [];
            shortFrame.click(tallCard.button);
            assert.strictEqual(JSON.stringify(shortFrame.observers[0].targets.map((target) => target.textContent)), JSON.stringify(['Reset password', 'alex.smith@example.com']));
            shortFrame.seen({ isVisible: true, isIntersecting: true, intersectionRatio: 1 });
            now = 500;
            assert.strictEqual(shortFrame.click(tallCard.button), true, 'not held for good in a short frame');

            // A guarded submit button: a disabled one comes first, so Enter in the form submits nothing; never autofocused.
            now = 0;
            const forms = makeGuard({ guards: [] });
            const form = { id: '' };
            const save = new forms.Element(true, { guard: 'settings' });
            save.type = 'submit';
            save.form = form;
            save.autofocus = true;
            forms.document.activeElement = save;
            forms.document.querySelectorAll = (selector) => selector === '[data-guard]' ? [save] : [];
            forms.click(save);
            assert.strictEqual(form.id, 'ship-guarded-form-1');
            assert.strictEqual(forms.prepended.length, 1);
            const blocker = forms.prepended[0];
            assert.strictEqual(blocker.type, 'submit');
            assert.strictEqual(blocker.disabled, true);
            assert.strictEqual(blocker.hidden, true);
            assert.strictEqual(blocker.attributes.form, 'ship-guarded-form-1');
            assert.strictEqual(save.autofocus, false);
            assert.strictEqual(forms.document.activeElement, null, 'the focus it had at load is taken away');
            forms.listeners['doc:visibilitychange'].forEach((handler) => handler());
            forms.click(save);
            assert.strictEqual(forms.prepended.length, 1, 'once per form');
            """);
    }

    [Fact]
    public void Without_IntersectionObserver_v2_a_guarded_click_needs_the_button_on_screen_and_the_person_to_confirm_its_them()
    {
        RunInNode(GuardPage + """
            (async () => {
              now = 0;
              const v1 = makeGuard({ v2: false });
              v1.seen({ isIntersecting: true, intersectionRatio: 1 });
              now = 499;
              assert.strictEqual(v1.click(), false);
              assert.strictEqual(v1.stepUps.length, 0, 'not even asked before it was on screen long enough');
              now = 500;
              assert.strictEqual(v1.click(), false, 'held until the person confirms');
              assert.strictEqual(v1.note().textContent, 'Confirm it\'s you to go on');
              assert.deepStrictEqual(v1.stepUps.slice(), [500]);
              await new Promise((resolve) => setImmediate(resolve));
              assert.strictEqual(v1.clicked.length, 1, 'confirmed: the click goes on, once');
              assert.strictEqual(v1.clicked[0], v1.button);
              assert.strictEqual(v1.note().hidden, true);
              assert.strictEqual(v1.click(v1.button, false), false, 'and the pass is gone after it');

              v1.answer(false);
              assert.strictEqual(v1.click(), false);
              await new Promise((resolve) => setImmediate(resolve));
              assert.strictEqual(v1.clicked.length, 1, 'cancelled: nothing happens');
              assert.strictEqual(v1.note().textContent, 'Click again to confirm');

              assert.strictEqual(v1.click(v1.proof), true, 'a form that proves who\'s there itself isn\'t asked again');
              v1.seen({ isIntersecting: true, intersectionRatio: 0.5 });
              now = 1500;
              assert.strictEqual(v1.click(), false, 'half the button clipped away');
              v1.seen({ isIntersecting: false, intersectionRatio: 0 });
              now = 2000;
              assert.strictEqual(v1.click(), false, 'scrolled out of sight');

              now = 0;
              const none = makeGuard({ observer: false });
              now = 499;
              assert.strictEqual(none.click(none.proof), false, 'with nothing to measure, from when it appeared');
              now = 500;
              assert.strictEqual(none.click(none.proof), true);
              assert.strictEqual(none.click(), false);
              assert.strictEqual(none.stepUps.length, 1);

              now = 0;
              const signedOut = makeGuard({ v2: false, signedIn: 'false' });
              signedOut.seen({ isIntersecting: true, intersectionRatio: 1 });
              now = 500;
              assert.strictEqual(signedOut.click(), true, 'nobody signed in: registration\'s email code, for example, isn\'t held');
              assert.strictEqual(signedOut.stepUps.length, 0);

              now = 0;
              const chromium = makeGuard();
              chromium.seen({ isVisible: true, isIntersecting: true, intersectionRatio: 1 });
              now = 500;
              assert.strictEqual(chromium.click(), true, 'IntersectionObserver v2 keeps the normal rules');
              assert.strictEqual(chromium.stepUps.length, 0);

              const top = makeGuard({ framed: false });
              assert.strictEqual(top.listeners.click, undefined, 'SHIP\'s own window loads no guard at all');
              assert.strictEqual(top.click(), true);
              console.log('passed');
            })().catch((error) => { console.error(error); process.exit(1); });
            """, reportsItself: true);
    }
    [Fact]
    public void A_surface_says_hello_with_surfaces_and_theme_resizes_opens_SHIP_pages_in_the_tab_and_checks_its_context()
    {
        RunInNode(Page + """
            let height = 180;
            const content = { getBoundingClientRect: () => ({ height }) };
            const surfaceHosts = JSON.stringify([{ origin: 'https://homepage.example.com', capabilities: ['theme', 'surfaces'] }]);
            const page = makePage({ pathname: '/dock/surface/admin-user', elements: { '[data-ship-surface-content]': content },
              dataset: { shipDockHosts: surfaceHosts, shipSurface: 'admin.user', shipConsoleOrigins: '[]', shipApp: JSON.stringify({ id: 'io.github.joshlove007.ship', name: 'SHIP' }) } });
            const contexts = [];
            page.window.shipFrame.surfaceContext = (id) => contexts.push(id);
            tick(0);
            assert.deepStrictEqual(ofType(page, 'dock:hello')[0].data.capabilities, ['theme', 'surfaces']);
            page.send(welcome(['surfaces', 'theme']));
            tick(10);
            assert.deepStrictEqual(ofType(page, 'dock:resize').map((m) => m.data.height), [180], 'its height right after welcome');
            assert.strictEqual(ofType(page, 'dock:location').length, 0, 'no location or sections from a surface');
            assert.strictEqual(ofType(page, 'dock:sections').length, 0);

            // Content changes: whole pixels, only when it changed, at most 10 a second with the latest going out after.
            for (let i = 1; i <= 15; i += 1) { height = 180 + i + 0.4; page.changed(); tick(60); }
            const heights = ofType(page, 'dock:resize').map((m) => m.data.height);
            assert.ok(heights.every((h) => Number.isInteger(h)));
            assert.ok(heights.length <= 11, 'at most 10 a second after the first');
            tick(1000);
            assert.strictEqual(ofType(page, 'dock:resize').map((m) => m.data.height).pop(), 196);

            // Context: only for this surface, a lower-case objectGUID subject; a subject of the wrong type drops the message.
            page.send({ dock: 1, type: 'dock:context', surface: 'admin.user', subject: { kind: 'user', id: '6f1c0d9e-6f0c-4a7e-9a59-1f2d6e8c9b11' } });
            page.send({ dock: 1, type: 'dock:context', surface: 'admin.user', subject: { kind: 'user', id: '6F1C0D9E-6F0C-4A7E-9A59-1F2D6E8C9B11' } });
            page.send({ dock: 1, type: 'dock:context', surface: 'admin.user', subject: 'x' });
            page.send({ dock: 1, type: 'dock:context', surface: 'account.profile', subject: { kind: 'user', id: '6f1c0d9e-6f0c-4a7e-9a59-1f2d6e8c9b11' } });
            page.send({ dock: 1, type: 'dock:context', surface: 'admin.user' });
            page.send({ dock: 1, type: 'dock:context', surface: 'admin.user', subject: { kind: 'user', id: '6f1c0d9e-6f0c-4a7e-9a59-1f2d6e8c9b11' } }, { origin: 'https://other.example.com' });
            assert.deepStrictEqual(contexts, ['6f1c0d9e-6f0c-4a7e-9a59-1f2d6e8c9b11', null], 'the same subject twice is passed on once');

            // Links: SHIP pages through dock:open (2 a second), pages a host can't send the frame to at the top level.
            const click = (href, attributes = {}) => {
              const link = Object.assign(new page.context.Element(), {
                getAttribute: (name) => (name === 'href' ? href : attributes[name] ?? null),
                hasAttribute: (name) => name in attributes,
              });
              link.closest = () => link;
              const event = { target: link, button: 0, defaultPrevented: false, preventDefault() { this.defaultPrevented = true; } };
              page.docListeners.click.forEach((handler) => handler(event));
              return event.defaultPrevented;
            };
            assert.strictEqual(click('/admin/users/6f1c0d9e-6f0c-4a7e-9a59-1f2d6e8c9b11?tab=groups#x'), true);
            assert.deepStrictEqual(ofType(page, 'dock:open').map((m) => m.data), [{ dock: 1, type: 'dock:open', path: '/admin/users/6f1c0d9e-6f0c-4a7e-9a59-1f2d6e8c9b11?tab=groups' }]);
            click('/me');
            click('/people');
            assert.strictEqual(ofType(page, 'dock:open').length, 2, 'at most two a second');
            assert.strictEqual(click('/admin/users/6f1c0d9e-6f0c-4a7e-9a59-1f2d6e8c9b11?do=reset'), true);
            assert.strictEqual(click('/password'), true);
            assert.deepStrictEqual(page.window.opened.map((o) => o.url), ['/admin/users/6f1c0d9e-6f0c-4a7e-9a59-1f2d6e8c9b11?do=reset', '/password']);
            assert.strictEqual(click('/signin', { 'data-ship-surface-stay': '', 'data-ship-surface-tall': '' }), false, 'the frame\'s own sign-in goes ahead');
            tick(1000);
            assert.strictEqual(ofType(page, 'dock:resize').map((m) => m.data.height).pop(), 640, 'with room for it');
            assert.strictEqual(click('/x', { target: '_blank' }), false);
            assert.strictEqual(click('https://elsewhere.example/'), false);

            // Docked for someone else, a surface shows that account nothing either (A18).
            const other = makePage({ pathname: '/dock/surface/account-profile', bar: { shipPerson: '11111111-1111-1111-1111-111111111111' },
              dataset: { shipDockHosts: surfaceHosts, shipSurface: 'account.profile', shipConsoleOrigins: '[]', shipApp: '{}' } });
            tick(0);
            other.send(welcome(['surfaces'], { subject: { kind: 'user', id: '22222222-2222-2222-2222-222222222222' } }));
            assert.strictEqual(other.document.documentElement.dataset.shipOtherPerson, '1');
            // admin.group takes a group, never a user (and the other way round above).
            const groupPage = makePage({ pathname: '/dock/surface/admin-group', elements: { '[data-ship-surface-content]': content },
              dataset: { shipDockHosts: surfaceHosts, shipSurface: 'admin.group', shipConsoleOrigins: '[]', shipApp: '{}' } });
            const groups = [];
            groupPage.window.shipFrame.surfaceContext = (id) => groups.push(id);
            tick(0);
            groupPage.send(welcome(['surfaces']));
            tick(10);
            groupPage.send({ dock: 1, type: 'dock:context', surface: 'admin.group', subject: { kind: 'user', id: '6f1c0d9e-6f0c-4a7e-9a59-1f2d6e8c9b11' } });
            tick(1000);
            groupPage.send({ dock: 1, type: 'dock:context', surface: 'admin.group', subject: { kind: 'group', id: '6f1c0d9e-6f0c-4a7e-9a59-1f2d6e8c9b11' } });
            assert.deepStrictEqual(groups, [null, '6f1c0d9e-6f0c-4a7e-9a59-1f2d6e8c9b11']);
            """);
    }

    [Fact]
    public void A_dialog_in_a_short_card_asks_for_its_full_height_and_puts_the_cursor_in_its_field()
    {
        RunInNode(Page + """
            const content = { getBoundingClientRect: () => ({ height: 180 }) };
            const surfaceHosts = JSON.stringify([{ origin: 'https://homepage.example.com', capabilities: ['surfaces'] }]);
            const page = makePage({ pathname: '/dock/surface/admin-user', elements: { '[data-ship-surface-content]': content },
              dataset: { shipDockHosts: surfaceHosts, shipSurface: 'admin.user', shipConsoleOrigins: '[]', shipApp: '{}' } });
            page.window.innerHeight = 236;
            tick(0);
            page.send(welcome(['surfaces']));
            tick(10);

            // "Confirm it's you" in a 236 px card (SH-29): held to 200 px, with 350 px of it scrolled out of view.
            let frame = 236;
            const focused = [];
            const scrolled = [];
            const field = { focus: (options) => focused.push(options), scrollIntoView: (options) => scrolled.push(options) };
            const body = { scrollHeight: 550, get clientHeight() { return Math.min(550, frame - 36 - 40); } };
            const dialog = {
              getBoundingClientRect: () => ({ height: Math.min(590, frame - 36) }),
              scrollHeight: 0, clientHeight: 0,
              querySelectorAll: (selector) => selector === '.mud-dialog-content' ? [body] : [],
              querySelector: () => field,
              contains: () => false,
            };
            page.document.querySelectorAll = (selector) => selector === '.mud-dialog' ? [dialog] : [];
            page.changed();
            tick(100);
            const asked = ofType(page, 'dock:resize').at(-1).data.height;
            assert.strictEqual(asked, 236 + 390, 'the frame as it is now and what is out of view');

            // The page changes again before the host applies that: the same layout asks the same, never more each time.
            const sentBefore = ofType(page, 'dock:resize').length;
            for (let change = 0; change < 4; change += 1) {
              page.changed();
              tick(150);
            }
            const later = ofType(page, 'dock:resize').slice(sentBefore).map((m) => m.data.height);
            assert.ok(later.every((h) => h === asked), `no growth while the frame stays 236 px: ${later}`);
            assert.strictEqual(ofType(page, 'dock:resize').at(-1).data.height, asked);

            // The host gives the room each time; the frame and margins take more than allowed for, so a little is still
            // hidden at first, and the ask grows past it until nothing is, then stays.
            for (let round = 0; round < 5; round += 1) {
              frame = ofType(page, 'dock:resize').at(-1).data.height;
              page.window.innerHeight = frame;
              page.changed();
              tick(100);
            }
            const settled = ofType(page, 'dock:resize').at(-1).data.height;
            assert.strictEqual(body.scrollHeight - body.clientHeight, 0, 'nothing of it is hidden');
            assert.strictEqual(frame, settled, 'it settles');
            assert.ok(settled <= 590 + 40, 'no more than it needs');
            tick(300);
            assert.strictEqual(focused.length, 1, 'the cursor goes to its field once');
            assert.strictEqual(JSON.stringify(focused[0]), JSON.stringify({ preventScroll: true }));
            assert.strictEqual(scrolled.length, 1);

            // A second dialog opened while the person is already in one of its controls (the "With the reset" checkbox):
            // neither the cursor nor the view moves to its first field.
            const moved = [];
            const checkbox = { matches: (selector) => selector.includes('input') };
            const second = Object.assign({}, dialog, {
              querySelector: () => ({ focus: () => moved.push('focus'), scrollIntoView: () => moved.push('scroll') }),
              contains: (element) => element === checkbox,
            });
            page.document.activeElement = checkbox;
            page.document.querySelectorAll = (selector) => selector === '.mud-dialog' ? [dialog, second] : [];
            page.changed();
            tick(500);
            assert.strictEqual(moved.length, 0, 'someone already in a control stays where they are');
            // Not in a control: a new dialog gets both.
            const third = Object.assign({}, second, { contains: () => false });
            page.document.activeElement = null;
            page.document.querySelectorAll = (selector) => selector === '.mud-dialog' ? [dialog, second, third] : [];
            page.changed();
            tick(500);
            assert.strictEqual(moved.join(','), 'focus,scroll');

            // All dialogs closed: the card goes back to its content's height.
            page.document.querySelectorAll = () => [];
            page.changed();
            tick(500);
            assert.strictEqual(ofType(page, 'dock:resize').at(-1).data.height, 180, 'no floor left once the dialogs close');
            """);
    }

    [Fact]
    public void A_dialog_gets_the_cursor_once_the_host_gives_it_room_however_late_or_after_a_second_without()
    {
        RunInNode(Page + """
            const content = { getBoundingClientRect: () => ({ height: 180 }) };
            const surfaceHosts = JSON.stringify([{ origin: 'https://homepage.example.com', capabilities: ['surfaces'] }]);
            const open = (frameOf) => {
              const page = makePage({ pathname: '/dock/surface/admin-user', elements: { '[data-ship-surface-content]': content },
                dataset: { shipDockHosts: surfaceHosts, shipSurface: 'admin.user', shipConsoleOrigins: '[]', shipApp: '{}' } });
              page.window.innerHeight = 236;
              tick(0);
              page.send(welcome(['surfaces']));
              tick(10);
              const moved = [];
              const body = { scrollHeight: 550, get clientHeight() { return Math.min(550, frameOf() - 76); } };
              const dialog = {
                getBoundingClientRect: () => ({ height: Math.min(590, frameOf() - 36) }),
                scrollHeight: 0, clientHeight: 0,
                querySelectorAll: (selector) => selector === '.mud-dialog-content' ? [body] : [],
                querySelector: () => ({ focus: () => moved.push('focus'), scrollIntoView: () => moved.push('scroll') }),
                contains: () => false,
              };
              page.document.querySelectorAll = (selector) => selector === '.mud-dialog' ? [dialog] : [];
              page.changed();
              tick(100);
              return { page, moved };
            };

            // A slow host: still clipped after 600 ms, so nothing moves yet; the resize that clears it brings the cursor.
            let frame = 236;
            const slow = open(() => frame);
            tick(500);
            assert.strictEqual(slow.moved.length, 0, 'not while the field may be cut off');
            frame = 640;
            slow.page.window.innerHeight = frame;
            slow.page.changed();
            tick(100);
            assert.strictEqual(slow.moved.join(','), 'focus,scroll', 'once nothing is hidden');
            tick(2000);
            assert.strictEqual(slow.moved.length, 2, 'and only once');

            // A host that never resizes: the cursor still goes to the field after a second.
            const stuck = open(() => 236);
            tick(500);
            assert.strictEqual(stuck.moved.length, 0);
            tick(600);
            assert.strictEqual(stuck.moved.join(','), 'focus,scroll');

            // A clipped Reset password waiting on that second, then "Confirm it's you" opens over it and its code field
            // has the cursor: the one underneath takes nothing when its time comes, and gets it once it's on top again.
            const covered = open(() => 236);
            const lower = covered.page.document.querySelectorAll('.mud-dialog')[0];
            const code = { matches: () => true };
            const upper = { getBoundingClientRect: () => ({ height: 200 }), scrollHeight: 0, clientHeight: 0, querySelectorAll: () => [],
              querySelector: () => ({ focus: () => covered.moved.push('upper'), scrollIntoView: () => {} }), contains: (element) => element === code };
            covered.page.document.activeElement = code;
            covered.page.document.querySelectorAll = (selector) => selector === '.mud-dialog' ? [lower, upper] : [];
            covered.page.changed();
            tick(1500);
            assert.strictEqual(covered.moved.length, 0, 'nothing pulled out from under the code field');
            covered.page.document.activeElement = null;
            covered.page.document.querySelectorAll = (selector) => selector === '.mud-dialog' ? [lower] : [];
            covered.page.changed();
            tick(1500);
            assert.strictEqual(covered.moved.join(','), 'focus,scroll', 'on top again, it gets them');
            """);
    }

    [Fact]
    public void A_surface_passes_the_welcome_tab_on_too()
    {
        RunInNode(Page + """
            const content = { getBoundingClientRect: () => ({ height: 180 }) };
            const surfaceHosts = JSON.stringify([{ origin: 'https://homepage.example.com', capabilities: ['theme', 'surfaces'] }]);
            const page = makePage({ pathname: '/dock/surface/account-profile', elements: { '[data-ship-surface-content]': content },
              dataset: { shipDockHosts: surfaceHosts, shipSurface: 'account.profile', shipConsoleOrigins: '[]', shipApp: '{}' } });
            tick(0);
            page.send(welcome(['surfaces', 'theme'], { host: { name: 'HomePort', tab: '/tab/Ship2' } }));
            const told = [];
            page.window.shipFrame.connect({ invokeMethodAsync: (method, origin, tab) => {
              if (method === 'HostWelcomed') { told.push([origin, tab]); } return Promise.resolve(); } });
            assert.deepStrictEqual(told, [['https://homepage.example.com', '/tab/Ship2']]);
            """);
    }

    [Fact]
    public void A_surface_refuses_a_welcome_without_surfaces_and_waits_for_a_rate_limited_tall_resize_before_sign_in()
    {
        RunInNode(Page + """
            let height = 180;
            const content = { getBoundingClientRect: () => ({ height }) };
            const surfaceHosts = JSON.stringify([{ origin: 'https://homepage.example.com', capabilities: ['theme', 'surfaces'] }]);
            const page = makePage({ pathname: '/dock/surface/account-profile', elements: { '[data-ship-surface-content]': content },
              dataset: { shipDockHosts: surfaceHosts, shipSurface: 'account.profile', shipConsoleOrigins: '[]', shipApp: '{}' } });
            page.document.documentElement.dataset.shipDockPending = '1';
            tick(0);
            page.send(welcome(['theme']));
            assert.strictEqual(page.document.documentElement.dataset.shipDockPending, '1', 'a theme-only welcome cannot pin the host');
            assert.strictEqual(ofType(page, 'dock:resize').length, 0);
            page.send(welcome(['surfaces', 'theme']));
            assert.strictEqual(page.document.documentElement.dataset.shipDockPending, undefined);
            assert.strictEqual(ofType(page, 'dock:resize').length, 1);

            for (let i = 1; i < 10; i += 1) { height = 180 + i; page.changed(); tick(60); }
            let clicked = 0;
            const link = Object.assign(new page.context.Element(), {
              getAttribute: (name) => name === 'href' ? '/signin?returnUrl=%2Fdock%2Fsurface%2Faccount-profile' : null,
              hasAttribute: (name) => name === 'data-ship-surface-tall' || name === 'data-ship-surface-stay',
              click() { clicked++; },
            });
            link.closest = () => link;
            const event = { target: link, button: 0, defaultPrevented: false, preventDefault() { this.defaultPrevented = true; } };
            page.docListeners.click.forEach((handler) => handler(event));
            assert.strictEqual(event.defaultPrevented, true, 'the rate limit holds back sign-in');
            assert.strictEqual(clicked, 0);
            tick(250);
            assert.strictEqual(clicked, 0, 'the retry still waits for the rate limit');
            tick(250);
            assert.strictEqual(ofType(page, 'dock:resize').at(-1).data.height, 640);
            assert.strictEqual(clicked, 1, 'navigation runs only after the tall resize went out');
            """);
    }

    [Fact]
    public void Sign_in_pages_in_a_surface_keep_640_pixels_and_report_larger_content_changes()
    {
        RunInNode(Page + """
            let height = 180;
            const content = { getBoundingClientRect: () => ({ height }) };
            const surfaceHosts = JSON.stringify([{ origin: 'https://homepage.example.com', capabilities: ['surfaces'] }]);
            const page = makePage({ pathname: '/signin', elements: { '[data-ship-surface-content]': content },
              dataset: { shipDockHosts: surfaceHosts, shipSurface: 'account.security', shipSurfaceSignin: '1', shipConsoleOrigins: '[]', shipApp: '{}' } });
            tick(0);
            page.send(welcome(['surfaces']));
            assert.deepStrictEqual(ofType(page, 'dock:resize').map((m) => m.data.height), [640]);
            assert.strictEqual(ofType(page, 'dock:location').length, 0);
            height = 720.4;
            page.changed();
            tick(1000);
            assert.strictEqual(ofType(page, 'dock:resize').at(-1).data.height, 721);
            height = 180;
            page.changed();
            tick(1000);
            assert.strictEqual(ofType(page, 'dock:resize').at(-1).data.height, 640);
            const link = Object.assign(new page.context.Element(), { getAttribute: () => '/forgot', hasAttribute: () => false });
            link.closest = () => link;
            const event = { target: link, button: 0, defaultPrevented: false, preventDefault() { this.defaultPrevented = true; } };
            page.docListeners.click.forEach((handler) => handler(event));
            assert.strictEqual(event.defaultPrevented, false, 'sign-in links still navigate in their own frame');
            assert.strictEqual(ofType(page, 'dock:open').length, 0);
            """);
    }

    [Fact]
    public void A_save_tells_the_host_the_kind_and_objectGUID_at_most_twice_a_second_keeping_the_latest()
    {
        RunInNode(Page + """
            const changesHosts = JSON.stringify([{ origin: 'https://homepage.example.com', capabilities: ['theme', 'changes'] }]);
            const id = (n) => `0000000${n}-0000-4000-8000-000000000000`;
            const changed = (page) => ofType(page, 'dock:changed').map((message) => message.data);
            const make = (dataset = {}) => makePage({ dataset: Object.assign({ shipDockHosts: changesHosts, shipConsoleOrigins: '[]', shipApp: '{}' }, dataset) });

            // Saved before the welcome: it waits.
            const page = make();
            tick(0);
            page.window.shipFrame.changed('user', id(1));
            assert.strictEqual(changed(page).length, 0);
            page.send(welcome(['changes']));
            assert.deepStrictEqual(changed(page), [{ dock: 1, type: 'dock:changed', kind: 'user', id: id(1) }]);
            assert.strictEqual(ofType(page, 'dock:changed')[0].origin, 'https://homepage.example.com');

            // Two a second; over that the latest unsent one goes later.
            page.window.shipFrame.changed('group', id(2));
            page.window.shipFrame.changed('user', id(3));
            page.window.shipFrame.changed('user', id(4));
            assert.strictEqual(changed(page).length, 2);
            tick(999);
            assert.strictEqual(changed(page).length, 2);
            tick(1000);
            assert.deepStrictEqual(changed(page).map((message) => message.id), [id(1), id(2), id(4)]);
            tick(5000);
            assert.strictEqual(changed(page).length, 3);

            // Only a user or group, only a lower-case objectGUID.
            page.window.shipFrame.changed('computer', id(5));
            page.window.shipFrame.changed('user', 'AAAAAAAA-0000-4000-8000-000000000000');
            page.window.shipFrame.changed('user', 'jane.admin');
            assert.strictEqual(changed(page).length, 3);

            // A surface sends it too.
            const surface = make({ shipSurface: 'admin.user', shipDockHosts: JSON.stringify([{ origin: 'https://homepage.example.com', capabilities: ['surfaces', 'changes'] }]) });
            tick(0);
            surface.send(welcome(['surfaces', 'changes']));
            surface.window.shipFrame.changed('user', id(6));
            assert.strictEqual(changed(surface).length, 1);

            // Not granted by the host, or not approved here: nothing.
            const refused = make();
            tick(0);
            refused.send(welcome(['theme']));
            refused.window.shipFrame.changed('user', id(7));
            tick(3000);
            assert.strictEqual(changed(refused).length, 0);
            const unapproved = make({ shipDockHosts: hosts });
            tick(0);
            unapproved.send(welcome(['changes']));
            unapproved.window.shipFrame.changed('user', id(8));
            assert.strictEqual(changed(unapproved).length, 0);
            """);
    }

    // ship.js on the pairing page: each "SHIP will let it" line follows the boxes it needs, and "Show parts of SHIP" needs at
    // least one surface the answer would keep, so it's hidden with every surface unticked or only a console editor left.
    [Fact]
    public void The_pairing_summary_shows_parts_of_SHIP_only_while_a_surface_would_be_kept()
    {
        RunInNode("""
            const vm = require('vm');
            const fs = require('fs');
            const assert = require('assert');
            const dir = process.argv[2];
            const listeners = {};
            const boxes = {};
            const lines = [];
            const any = () => new Proxy(function () {}, { get: (t, k) => k === Symbol.toPrimitive ? () => '' : any(), apply: () => any(), construct: () => any() });
            const document = new Proxy({
              addEventListener: (type, handler) => { (listeners[type] ||= []).push(handler); },
              querySelectorAll: (selector) => selector === '.ship-connect-summary [data-ship-requires]' ? lines : [],
              querySelector: () => null,
              getElementById: (id) => boxes[id] || null,
              documentElement: { dataset: {}, classList: { add() {}, remove() {}, toggle() {}, contains() { return false; } }, getAttribute: () => null, setAttribute() {} },
              readyState: 'loading',
            }, { get: (t, k) => (k in t ? t[k] : any()) });
            const window = new Proxy({ addEventListener() {}, matchMedia: () => ({ matches: false, addEventListener() {} }), location: { pathname: '/', search: '' } },
              { get: (t, k) => (k in t ? t[k] : any()) });
            vm.runInContext(fs.readFileSync(`${dir}/ship.js`, 'utf8'), vm.createContext({
              document, window, console, setTimeout, clearTimeout, navigator: {}, localStorage: { getItem: () => null, setItem() {} },
              Element: function () {}, HTMLElement: function () {}, CSS: { escape: (s) => s }, URL, URLSearchParams,
              MutationObserver: class { observe() {} }, ResizeObserver: class { observe() {} }, IntersectionObserver: class { observe() {} },
            }));

            const box = (id, checked) => { boxes[id] = { id, type: 'checkbox', checked, closest: (selector) => selector === '.ship-connect-form' ? {} : null }; return boxes[id]; };
            const line = (requires, requiresAny) => {
              const element = { hidden: false, getAttribute: (name) => name === 'data-ship-requires' ? requires : name === 'data-ship-requires-any' ? (requiresAny ?? null) : null };
              lines.push(element);
              return element;
            };
            const change = (target) => listeners.change.forEach((handler) => handler({ target }));

            const caps = box('ship-cap-surfaces', true);
            const profile = box('ship-surface-account-profile', true);
            const user = box('ship-surface-admin-user', true);
            const consoleBox = box('ship-console', false);
            const parts = line('ship-cap-surfaces', 'ship-cap-surfaces ship-surface-account-profile | ship-cap-surfaces ship-surface-admin-user ship-console');
            const none = line('ship-cap-surfaces', '');
            const profileLine = line('ship-cap-surfaces ship-surface-account-profile');

            change(caps);
            assert.strictEqual(parts.hidden, false, 'the profile would be kept');
            assert.strictEqual(none.hidden, true, 'no surface offered: never shown');
            assert.strictEqual(profileLine.hidden, false);

            profile.checked = false;
            change(profile);
            assert.strictEqual(parts.hidden, true, 'only a console editor left, with the console unticked');
            consoleBox.checked = true;
            change(consoleBox);
            assert.strictEqual(parts.hidden, false, 'the console editor would be kept now');
            user.checked = false;
            change(user);
            assert.strictEqual(parts.hidden, true, 'every surface unticked');
            profile.checked = true;
            user.checked = true;
            caps.checked = false;
            change(caps);
            assert.strictEqual(parts.hidden, true, 'the capability unticked');
            assert.strictEqual(profileLine.hidden, true);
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
