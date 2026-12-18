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
