using System.Diagnostics;

namespace Ship.Tests;

/// <summary>
/// The portal's own script (wwwroot/js/ship.js), run in Node with a small stand-in for the page, since the browser parts
/// can't be reached from the server side. Skipped where Node isn't installed.
/// </summary>
public class ShipScriptTests
{
    private const string Page = """
        const fs = require('fs');
        const vm = require('vm');
        const assert = require('assert');
        const timers = [];
        const documentHandlers = {};
        const windowHandlers = {};
        const onPage = [];
        let observed;
        const document = {
          readyState: 'complete',
          visibilityState: 'visible',
          documentElement: {},
          addEventListener: (type, handler) => { documentHandlers[type] = handler; },
          querySelectorAll: (selector) => selector === '[data-ship-secret-for]' ? onPage : [],
          createTextNode: (text) => ({ text }),
          createElement: (tag) => {
            const element = { tag, clicked: false, removed: false, click: () => { element.clicked = true; }, remove: () => { element.removed = true; } };
            return element;
          },
          body: { children: [], appendChild: (child) => { document.body.children.push(child); } },
        };
        const window = { addEventListener: (type, handler) => { windowHandlers[type] = handler; } };
        class MutationObserver { constructor(callback) { observed = callback; } observe() {} }
        const context = { window, document, MutationObserver, HTMLImageElement: class {}, setTimeout: (run, ms) => timers.push({ run, ms }), Number };
        vm.createContext(context);
        vm.runInContext(fs.readFileSync(process.argv[2], 'utf8'), context);
        const secret = (text) => {
          const element = {
            nodeType: 1, text, classes: [], dataset: { shipSecretFor: '30000', shipSecretMask: '****' },
            matches: (selector) => selector === '[data-ship-secret-for]',
            querySelectorAll: () => [],
            replaceChildren: (...nodes) => { element.text = nodes.map((node) => node.text).join(''); },
          };
          element.classList = { add: (name) => element.classes.push(name) };
          return element;
        };

        """;

    [Fact]
    public void Grid_keys_are_kept_from_scrolling_only_on_cells_so_header_buttons_still_work_with_space()
    {
        RunInNode(Page + """
            const handlers = {};
            context.window.ship.gridKeys({ addEventListener: (type, handler) => { handlers[type] = handler; } });
            const press = (key, onCell) => {
              let prevented = false;
              handlers.keydown({ key, target: { closest: (selector) => onCell && selector === '[role="gridcell"]' ? {} : null }, preventDefault: () => { prevented = true; } });
              return prevented;
            };
            assert.ok(press(' ', true));
            assert.ok(press('ArrowLeft', true));
            assert.ok(!press(' ', false), 'Space on a header button');
            assert.ok(!press('Enter', false));
            assert.ok(!press('Tab', true));
            """);
    }

    [Fact]
    public void A_download_clicks_a_temporary_link_instead_of_leaving_the_page()
    {
        RunInNode(Page + """
            context.window.ship.download('/admin/queries/export?link=abc');
            const [link] = document.body.children;
            assert.strictEqual(link.tag, 'a');
            assert.strictEqual(link.href, '/admin/queries/export?link=abc');
            assert.strictEqual(link.download, '');
            assert.ok(link.clicked);
            assert.ok(link.removed);
            assert.strictEqual(window.location, undefined);
            """);
    }

    [Fact]
    public void A_shown_secret_leaves_the_page_after_its_time_or_when_the_page_is_hidden_without_the_server()
    {
        RunInNode(Page + """
            const timed = secret('first-secret');
            observed([{ addedNodes: [timed] }]);
            assert.strictEqual(timers.length, 1);
            assert.strictEqual(timers[0].ms, 30000);
            assert.strictEqual(timed.text, 'first-secret');
            timers[0].run();
            assert.strictEqual(timed.text, '****');
            assert.ok(timed.classes.includes('masked'));

            const hidden = secret('second-secret');
            onPage.push(hidden);
            observed([{ addedNodes: [hidden] }]);
            document.visibilityState = 'hidden';
            documentHandlers.visibilitychange();
            assert.strictEqual(hidden.text, '****');

            const left = secret('third-secret');
            onPage.length = 0;
            onPage.push(left);
            windowHandlers.pagehide();
            assert.strictEqual(left.text, '****');
            """);
    }

    [Fact]
    public void A_secret_that_arrives_while_the_page_is_hidden_is_masked_at_once()
    {
        RunInNode(Page + """
            document.visibilityState = 'hidden';
            const late = secret('late-secret');
            observed([{ addedNodes: [late] }]);
            assert.strictEqual(late.text, '****');
            assert.ok(late.classes.includes('masked'));
            assert.strictEqual(timers.length, 0);
            """);
    }

    [Fact]
    public void The_tree_pane_as_a_modal_makes_the_rest_of_the_layout_inert_closes_on_escape_and_gives_focus_back()
    {
        RunInNode(Page + """
            const node = (name, parent, attrs = {}) => {
              const element = { name, inert: false, children: [], parentElement: parent || null, attrs, isConnected: true,
                hasAttribute: (attr) => attr in element.attrs, closest: () => null, querySelector: () => null, getClientRects: () => [{}],
                focus: () => { document.activeElement = element; } };
              if (parent) {
                parent.children.push(element);
              }
              return element;
            };
            const layout = node('layout');
            const appBar = node('appbar', layout);
            const main = node('main', layout);
            const header = node('header', main);
            const opener = node('opener', header);
            const shell = node('shell', main);
            const backdrop = node('backdrop', shell, { 'data-ship-modal-keep': '' });
            const pane = node('pane', shell);
            const close = node('close', pane);
            const lastLink = node('last', pane);
            const page = node('page', shell);
            const search = node('search', page);
            const popovers = node('popovers');
            const alreadyInert = node('dialog', shell);
            alreadyInert.inert = true;
            const skip = node('skip');
            document.querySelectorAll = (selector) => selector.includes('[data-ship-modal-outside]') && selector.includes('.mud-popover-provider') ? [skip, popovers] : [];
            pane.closest = (selector) => selector === '.mud-layout' ? layout : null;
            pane.querySelector = () => close;
            pane.querySelectorAll = () => [close, lastLink];
            pane.contains = (element) => element === pane || element === close || element === lastLink;
            document.removeEventListener = (type, handler) => { if (documentHandlers[type] === handler) delete documentHandlers[type]; };
            document.getElementById = (id) => id === 'opener' ? opener : null;
            let wide;
            window.matchMedia = () => ({ matches: false, addEventListener: (type, handler) => { wide = handler; }, removeEventListener: () => { wide = null; } });
            const asked = [];
            const owner = { invokeMethodAsync: (method) => asked.push(method) };

            document.activeElement = opener;
            context.window.ship.modal.open(pane, owner, 'opener', '(min-width: 961px)');
            assert.deepStrictEqual([appBar, header, page, skip, popovers, backdrop, pane, main].map((element) => element.inert), [true, true, true, true, true, false, false, false]);
            assert.strictEqual(document.activeElement, close);

            // Tab goes round inside the pane, both ways.
            let prevented = false;
            const press = (key, shiftKey) => documentHandlers.keydown({ key, shiftKey, preventDefault: () => { prevented = true; } });
            press('Tab', true);
            assert.ok(prevented);
            assert.strictEqual(document.activeElement, lastLink);
            prevented = false;
            press('Tab', false);
            assert.ok(prevented);
            assert.strictEqual(document.activeElement, close);
            prevented = false;
            press('Tab', false);
            assert.ok(!prevented, 'Tab between controls in the pane is left to the browser');
            assert.deepStrictEqual(asked, []);
            documentHandlers.keydown({ key: 'Escape', preventDefault: () => { prevented = true; } });
            assert.ok(prevented);
            wide({ matches: true });
            assert.deepStrictEqual(asked, ['CloseFromScript', 'CloseFromScript']);

            context.window.ship.modal.close(true);
            assert.deepStrictEqual([appBar, header, page, skip, popovers].map((element) => element.inert), [false, false, false, false, false]);
            assert.ok(alreadyInert.inert, 'something inert before stays inert');
            assert.strictEqual(document.activeElement, opener);
            assert.strictEqual(documentHandlers.keydown, undefined);
            assert.strictEqual(wide, null);

            // A tap that didn't focus the button: focus still goes back to the button, not the search box that had it.
            document.activeElement = search;
            context.window.ship.modal.open(pane, owner, 'opener', null);
            context.window.ship.modal.close(true);
            assert.strictEqual(document.activeElement, opener);

            // Closed after following a link: focus stays where the new page put it.
            context.window.ship.modal.open(pane, owner, 'opener', null);
            context.window.ship.modal.close(false);
            assert.strictEqual(document.activeElement, close);
            """);
    }

    [Fact]
    public void A_media_watch_reports_each_change_until_it_is_stopped()
    {
        RunInNode(Page + """
            let listener;
            window.matchMedia = (query) => ({
              query,
              addEventListener: (type, handler) => { if (type === 'change') listener = handler; },
              removeEventListener: (type, handler) => { if (listener === handler) listener = null; },
            });
            const calls = [];
            const owner = { invokeMethodAsync: (method, matches) => calls.push([method, matches]) };
            const watch = context.window.ship.watchMedia('(max-width: 600px)', owner, 'OnLayoutChanged');
            listener({ matches: false });
            listener({ matches: true });
            assert.deepStrictEqual(calls, [['OnLayoutChanged', false], ['OnLayoutChanged', true]]);
            watch.stop();
            assert.strictEqual(listener, null);
            """);
    }

    [Theory]
    [InlineData(true, true)]
    [InlineData(false, false)]
    public void Search_boxes_get_the_cursor_only_with_a_mouse_so_a_phone_keyboard_doesnt_cover_the_list(bool finePointer, bool focused)
    {
        RunInNode(Page + $$"""
            let focused = false;
            const input = { focus: () => { focused = true; } };
            window.matchMedia = (query) => ({ matches: query === '(pointer: fine)' && {{(finePointer ? "true" : "false")}} });
            context.window.ship.focusIfFinePointer({ querySelector: () => input });
            assert.strictEqual(focused, {{(focused ? "true" : "false")}});
            """);
    }

    [Fact]
    public void A_held_sign_in_whose_challenge_ran_out_while_solving_gets_a_fresh_one_before_it_is_sent()
    {
        RunInNode(Page + """
            // The browser's clock is an hour ahead of the server's: only the time the challenge has left counts.
            let clock = 1000000000 + 3600000;
            const workers = [];
            class Worker { constructor(url) { this.url = url; workers.push(this); } postMessage(message) { this.message = message; } terminate() {} }
            const fetched = [];
            const fetchFresh = async (url) => {
              fetched.push(url);
              return { ok: true, json: async () => ({ token: 'fresh-token', nonce: '22'.repeat(16), difficulty: 11, validFor: 600000 }) };
            };
            const challengeField = { value: 'first-token' };
            const text = { textContent: '' };
            const bar = { hidden: false, value: 0 };
            const status = { hidden: true, classList: { toggle: () => {} },
              querySelector: (selector) => selector === '[data-ship-bot-check-text]' ? text : selector === 'progress' ? bar : null };
            const button = { disabled: false };
            let submitted = [];
            let onSubmit;
            const answer = { value: '', dataset: { validFor: '600000', refresh: '/signin/bot-check', worker: '/js/bot-check-worker.js', shipBotCheck: '11'.repeat(16), difficulty: '10' } };
            answer.form = {
              querySelector: (selector) => ({ 'input[name="botCheck"]': challengeField, '[data-ship-bot-check-status]': status, 'button[type="submit"]': button })[selector] || null,
              addEventListener: (type, handler) => { if (type === 'submit') onSubmit = handler; },
              submit: () => submitted.push([challengeField.value, answer.value]),
            };
            const formDocument = Object.assign({}, document, { querySelectorAll: (selector) => selector === 'input[data-ship-bot-check]' ? [answer] : [] });
            // The page was asked for 3 seconds before the script ran; its challenge's 10 minutes count from then.
            const scriptStart = clock;
            const performance = { timeOrigin: clock - 3500, getEntriesByType: (type) => type === 'navigation' ? [{ requestStart: 500 }] : [] };
            const formContext = { window: { addEventListener: () => {}, performance }, document: formDocument, MutationObserver, HTMLImageElement: class {},
              setTimeout: () => {}, Number, Worker, fetch: fetchFresh, Date: { now: () => clock } };
            vm.createContext(formContext);
            vm.runInContext(fs.readFileSync(process.argv[2], 'utf8'), formContext);
            const settle = () => new Promise((resolve) => setImmediate(resolve));
            (async () => {
              const submit = () => {
                let prevented = false;
                onSubmit({ preventDefault: () => { prevented = true; } });
                return prevented;
              };
              assert.strictEqual(workers.length, 1);
              assert.ok(submit(), 'held until the check is done');

              // Solved in time: sent with the page's own challenge, whatever the browser's clock says.
              clock += 60000;
              workers[0].onmessage({ data: { counter: '42' } });
              await settle();
              assert.deepStrictEqual(submitted, [['first-token', '42']]);
              assert.deepStrictEqual(fetched, []);

              // Sent again with 4 seconds left by the page's request (7 by when the script started): too close to expiry, so
              // a fresh challenge is fetched and solved first.
              clock = scriptStart + 600000 - 7000;
              assert.ok(submit());
              await settle();
              assert.deepStrictEqual(fetched, ['/signin/bot-check']);
              assert.strictEqual(workers.length, 2);
              assert.strictEqual(workers[1].message.nonce[0], 0x22);
              assert.strictEqual(workers[1].message.difficulty, 11);

              // The tab slept past that one's expiry while the worker ran: its answer is never sent.
              clock += 11 * 60000;
              workers[1].onmessage({ data: { counter: '9' } });
              await settle();
              assert.strictEqual(submitted.length, 1, 'an answer to an expired challenge is never sent');
              assert.strictEqual(fetched.length, 2);
              assert.strictEqual(workers.length, 3);

              workers[2].onmessage({ data: { counter: '7' } });
              await settle();
              assert.deepStrictEqual(submitted, [['first-token', '42'], ['fresh-token', '7']]);
              console.log('passed');
            })().catch((error) => { console.error(error); process.exit(1); });
            """, reportsItself: true);
    }

    [Fact]
    public void A_sign_in_form_swapped_in_by_enhanced_navigation_times_its_challenge_from_that_request()
    {
        RunInNode(Page + """
            // An old tab: its document was asked for 20 minutes ago, then Blazor swaps the sign-in page in without a full load.
            let clock = 1000000000;
            const workers = [];
            class Worker { constructor(url) { this.url = url; workers.push(this); } postMessage(message) { this.message = message; } terminate() {} }
            const fetched = [];
            const challengeField = { value: 'page-token' };
            const status = { hidden: true, classList: { toggle: () => {} },
              querySelector: (selector) => selector === '[data-ship-bot-check-text]' ? { textContent: '' } : selector === 'progress' ? { hidden: false, value: 0 } : null };
            const answer = { value: '', dataset: { validFor: '600000', refresh: '/signin/bot-check', worker: '/js/bot-check-worker.js', shipBotCheck: '11'.repeat(16), difficulty: '10' } };
            answer.form = {
              querySelector: (selector) => ({ 'input[name="botCheck"]': challengeField, '[data-ship-bot-check-status]': status })[selector] || null,
              addEventListener: () => {},
              submit: () => {},
            };
            let swapped = false;
            const formDocument = Object.assign({}, document, { querySelectorAll: (selector) => swapped && selector === 'input[data-ship-bot-check]' ? [answer] : [] });
            const performance = { timeOrigin: clock - 20 * 60000, getEntriesByType: (type) => type === 'navigation' ? [{ requestStart: 500 }] : [] };
            const blazor = {};
            const formContext = {
              window: { addEventListener: () => {}, performance, Blazor: { addEventListener: (type, handler) => { blazor[type] = handler; } } },
              document: formDocument, MutationObserver, HTMLImageElement: class {}, setTimeout: () => {}, Number, Worker,
              fetch: async (url) => { fetched.push(url); throw new Error('no fetch expected'); }, Date: { now: () => clock },
            };
            vm.createContext(formContext);
            vm.runInContext(fs.readFileSync(process.argv[2], 'utf8'), formContext);
            assert.strictEqual(workers.length, 0);

            blazor.enhancednavigationstart();
            clock += 1500;
            swapped = true;
            blazor.enhancedload();

            // Solved with the challenge the swapped-in page carries: no extra one is fetched.
            assert.deepStrictEqual(fetched, []);
            assert.strictEqual(workers.length, 1);
            assert.strictEqual(workers[0].message.nonce[0], 0x11);
            """);
    }
    [Fact]
    public void The_bot_check_worker_finds_the_first_counter_node_s_own_sha256_accepts()
    {
        RunInNode(Page + """
            const crypto = require('crypto');
            const path = require('path');
            const posted = [];
            const self = { postMessage: (message) => posted.push(message) };
            const workerContext = { self };
            vm.createContext(workerContext);
            vm.runInContext(fs.readFileSync(path.join(path.dirname(process.argv[2]), 'bot-check-worker.js'), 'utf8'), workerContext);
            const zeroBits = (hash) => {
              let bits = 0;
              for (const value of hash) {
                if (value !== 0) {
                  return bits + Math.clz32(value) - 24;
                }

                bits += 8;
              }

              return bits;
            };
            const bits = (nonce, counter) => {
              const message = Buffer.alloc(24);
              Buffer.from(nonce).copy(message);
              message.writeBigUInt64BE(counter, 16);
              return zeroBits(crypto.createHash('sha256').update(message).digest());
            };
            const nonces = [
              Array(16).fill(0),
              Array(16).fill(255),
              Array.from({ length: 16 }, (_, i) => (i * 37 + 11) & 255),
              [...crypto.createHash('sha256').update('ship').digest().subarray(0, 16)],
            ];
            for (const nonce of nonces) {
              for (const difficulty of [1, 4, 8, 12]) {
                posted.length = 0;
                workerContext.job = { nonce, difficulty };
                vm.runInContext('self.onmessage({ data: job })', workerContext, { timeout: 10000 });
                const answer = posted.find((message) => 'counter' in message);
                assert.ok(answer, 'answered');
                const counter = BigInt(answer.counter);
                assert.ok(bits(nonce, counter) >= difficulty, `counter ${counter} for difficulty ${difficulty}`);
                for (let earlier = 0n; earlier < counter; earlier++) {
                  assert.ok(bits(nonce, earlier) < difficulty, `the first answer is ${earlier}, not ${counter}`);
                }
              }
            }

            posted.length = 0;
            self.onmessage({ data: { nonce: [1, 2, 3], difficulty: 8 } });
            assert.strictEqual(posted.length, 1);
            assert.strictEqual(posted[0].error, 'bad challenge');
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

        var shipJs = Path.Combine(directory.FullName, "src", "Ship.Portal", "wwwroot", "js", "ship.js");
        using var process = Process.Start(new ProcessStartInfo(node!, ["-", shipJs])
        {
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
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

        Assert.True(process.ExitCode == 0, errors.Result);
        Assert.Contains("passed", output.Result, StringComparison.Ordinal);
    }
}
