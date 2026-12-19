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

    private static void RunInNode(string script)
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
        process.StandardInput.Write(script + "\nconsole.log('passed');\n");
        process.StandardInput.Close();
        var output = process.StandardOutput.ReadToEndAsync(TestContext.Current.CancellationToken);
        var errors = process.StandardError.ReadToEnd();
        process.WaitForExit();

        Assert.True(process.ExitCode == 0, errors);
        Assert.Contains("passed", output.Result, StringComparison.Ordinal);
    }
}
