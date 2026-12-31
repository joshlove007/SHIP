using System.Diagnostics;
using System.Net;
using System.Net.WebSockets;
using Microsoft.AspNetCore.Components;
using Microsoft.AspNetCore.Components.Routing;
using Microsoft.AspNetCore.Components.Web;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Ship.Channel;
using Ship.Portal.Broker;
using Ship.Portal.Components.Setup;

namespace Ship.Tests.Hosting;

public class BrokerInstallTests
{
    private const string ExeHash = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    private const string ScriptHash = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";
    private const string Token = "SHIP1.eyJ1cmwiOiJ3c3M6Ly8xMC4wLjAuNTo4NDQzIn0";

    private static readonly (string, string)[] Release =
    [
        ("Ship:BrokerRelease:Version", "1.2.3"),
        ("Ship:BrokerRelease:Sha256", ExeHash.ToUpperInvariant()),
        ("Ship:BrokerRelease:ScriptSha256", ScriptHash),
    ];

    [Fact]
    public async Task A_portal_built_from_a_release_offers_one_command_pinned_to_that_release()
    {
        using var factory = new PortalFactory(Release);

        var html = await RenderAsync<BrokerInstallSteps>(factory, new() { ["Token"] = Token });

        Assert.Contains(
            "$s = Invoke-RestMethod 'https://github.com/joshlove007/SHIP/releases/download/v1.2.3/install-broker.ps1'; " +
            $"if ((Get-FileHash -InputStream ([IO.MemoryStream]::new([Text.Encoding]::UTF8.GetBytes($s)))).Hash -ne '{ScriptHash}') " +
            "{ throw 'install-broker.ps1 is not the one this SHIP portal expects, so it was not run.' }; " +
            $"& ([scriptblock]::Create($s)) -Version '1.2.3' -Sha256 '{ExeHash}' -Token '{Token}'</code>",
            html,
            StringComparison.Ordinal);
        Assert.Contains("Show manual steps", html, StringComparison.Ordinal);
        Assert.DoesNotContain("wasn't built from a SHIP release", html, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(null, true)]
    [InlineData("false", false)]
    public async Task A_portal_built_from_a_release_also_offers_to_install_the_broker_over_WinRM_unless_that_is_turned_off(string? enabled, bool offered)
    {
        using var factory = new PortalFactory([.. Release, ("Ship:RemoteInstall:Enabled", enabled ?? "true")]);

        var html = await RenderAsync<BrokerInstallSteps>(factory, new() { ["Token"] = Token });

        Assert.Equal(offered, html.Contains("Install it for me", StringComparison.Ordinal));
        Assert.Contains("Copy install command", html, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("not-a-hash")]
    public async Task Without_complete_release_information_the_setup_step_says_so_and_shows_the_manual_steps(string? scriptHash)
    {
        using var factory = new PortalFactory(
            ("Ship:BrokerRelease:Version", "1.2.3"), ("Ship:BrokerRelease:Sha256", ExeHash), ("Ship:BrokerRelease:ScriptSha256", scriptHash ?? string.Empty));

        var html = await RenderAsync<BrokerInstallSteps>(factory, new() { ["Token"] = Token });

        Assert.Contains("wasn't built from a SHIP release", html, StringComparison.Ordinal);
        Assert.Contains("actions/workflows/ci.yml", html, StringComparison.Ordinal);
        Assert.Contains($"& \"$env:ProgramFiles\\SHIP Broker\\ship-broker.exe\" enroll {Token}", html, StringComparison.Ordinal);
        Assert.DoesNotContain("Invoke-RestMethod", html, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("1.2.2+0123abc", "Broker update available")]
    [InlineData("1.2.3-rc.1", "Broker update available")]
    [InlineData("unknown", "Broker update available")]
    [InlineData("1.2.3+0123abc", null)]
    [InlineData("1.3.0", "newer than this portal")]
    public async Task The_broker_status_offers_an_update_when_the_connected_broker_is_another_version(string brokerVersion, string? expected)
    {
        using var factory = new PortalFactory(Release);

        await using var broker = await ConnectedBroker.StartAsync(factory, brokerVersion);

        var html = await RenderAsync<BrokerUpdateNotice>(factory, []);

        if (expected is null)
        {
            Assert.Equal(string.Empty, html.Trim());
            return;
        }

        Assert.Contains(expected, html, StringComparison.Ordinal);
        if (expected == "Broker update available")
        {
            // Upgrades keep the existing pairing, so the command carries no token.
            Assert.Contains($"& ([scriptblock]::Create($s)) -Version '1.2.3' -Sha256 '{ExeHash}'</code>", html, StringComparison.Ordinal);
        }
    }

    [Theory]
    [InlineData("1.2.3-rc.1", "1.2.3-rc.2", "Newer")]
    [InlineData("1.2.3-rc.2", "1.2.3-rc.10", "Newer")]
    [InlineData("1.2.3-beta", "1.2.3-rc.1", "Newer")]
    [InlineData("1.2.3-alpha", "1.2.3-alpha.1", "Newer")]
    [InlineData("1.2.3-alpha.1", "1.2.3-alpha.beta", "Newer")]
    [InlineData("1.2.3-rc.1", "1.2.3", "Newer")]
    [InlineData("1.2.3-rc.2", "1.2.3-rc.1", "UpdateAvailable")]
    [InlineData("1.2.3-alpha.beta", "1.2.3-alpha.1", "UpdateAvailable")]
    [InlineData("1.2.3", "1.2.3-rc.9", "UpdateAvailable")]
    [InlineData("1.2.3-rc.1", "1.2.3-rc.1+abc123", "Current")]
    public void A_broker_from_a_later_prerelease_is_newer_and_never_offered_a_downgrade(string portal, string broker, string expected)
    {
        var release = new Ship.Portal.Broker.BrokerRelease(portal, ExeHash, ScriptHash, null);

        Assert.Equal(expected, release.Compare(broker).ToString());
    }

    [Fact]
    public async Task No_update_is_suggested_by_a_portal_that_was_not_built_from_a_release()
    {
        using var factory = new PortalFactory();

        await using var broker = await ConnectedBroker.StartAsync(factory, "0.9.0");

        var html = await RenderAsync<BrokerUpdateNotice>(factory, []);

        Assert.Equal(string.Empty, html.Trim());
    }

    // The portal restarts first after an upgrade and the broker a little later.
    [Fact]
    public async Task The_notice_follows_the_broker_and_goes_once_the_versions_match()
    {
        using var factory = new PortalFactory(Release);
        await using var scope = factory.Services.CreateAsyncScope();
        ((IHostEnvironmentNavigationManager)scope.ServiceProvider.GetRequiredService<NavigationManager>()).Initialize("http://localhost/", "http://localhost/setup");
        await using var renderer = new HtmlRenderer(scope.ServiceProvider, scope.ServiceProvider.GetRequiredService<ILoggerFactory>());
        await using var old = await ConnectedBroker.StartAsync(factory, "1.2.2");
        var page = await renderer.Dispatcher.InvokeAsync(() => renderer.RenderComponentAsync<BrokerUpdateNotice>());
        Task<string> HtmlAsync() => renderer.Dispatcher.InvokeAsync(() => WebUtility.HtmlDecode(page.ToHtmlString()).Trim());
        Assert.Contains("is version 1.2.2", await HtmlAsync(), StringComparison.Ordinal);

        await using var upgraded = await ConnectedBroker.StartAsync(factory, "1.2.3");

        for (var wait = 0; wait < 200 && (await HtmlAsync()).Length > 0; wait++)
        {
            await Task.Delay(10, TestContext.Current.CancellationToken);
        }

        Assert.Equal(string.Empty, await HtmlAsync());
    }

    // A broker connected to the portal's hub, saying it is this version.
    private sealed class ConnectedBroker(WebSocket socket, Task connection) : IAsyncDisposable
    {
        public static async Task<ConnectedBroker> StartAsync(PortalFactory factory, string version)
        {
            var ct = TestContext.Current.CancellationToken;
            var hub = factory.Services.GetRequiredService<BrokerHub>();
            var (server, client) = WebSocketPair.Create();
            var connection = hub.RunConnectionAsync(server, ct);
            var broker = new BrokerChannelClient(new SilentHandler(), new ReplayGuard(TimeProvider.System), NullLogger<BrokerChannelClient>.Instance);
            _ = broker.RunSessionAsync(client, new BrokerHello(ChannelProtocol.Version, version, "DC1", "example.test"), ct)
                .ContinueWith(_ => { }, TaskScheduler.Default);
            for (var wait = 0; wait < 500 && hub.Status.Hello?.BrokerVersion != version; wait++)
            {
                await Task.Delay(10, ct);
            }

            Assert.Equal(version, hub.Status.Hello?.BrokerVersion);
            return new ConnectedBroker(client, connection);
        }

        public async ValueTask DisposeAsync()
        {
            socket.Abort();
            await connection;
        }

        private sealed class SilentHandler : IBrokerRequestHandler
        {
            public Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken) =>
                Task.FromResult(BrokerResponse.Fail(request.Id, BrokerErrorCodes.BrokerError, "Not asked for here."));
        }
    }

    // The one-line command hashes the script as text it re-encodes as UTF-8, which is only the file's own hash when the
    // file is plain ASCII without a byte order mark.
    [Fact]
    public void The_install_script_is_plain_ascii()
    {
        var bytes = File.ReadAllBytes(InstallScriptPath);

        Assert.NotEmpty(bytes);
        Assert.All(bytes, b => Assert.InRange(b, (byte)0x09, (byte)0x7E));
    }

    [Fact]
    public async Task The_install_script_refuses_a_file_whose_hash_does_not_match()
    {
        Assert.SkipUnless(OperatingSystem.IsWindows(), "The install script runs on Windows.");
        using var temp = new TempDirectory();
        var exe = Path.Combine(temp.Path, "ship-broker.exe");
        await File.WriteAllBytesAsync(exe, [1, 2, 3], TestContext.Current.CancellationToken);

        var (exitCode, output) = await RunInstallScriptAsync($"-Version 1.2.3 -Sha256 {ExeHash} -Source \"{exe}\" -WhatIf");

        Assert.True(exitCode == 1, output);
        Assert.Contains("doesn't match the expected SHA-256, so nothing was installed", output, StringComparison.Ordinal);
        Assert.Contains($"expected {ExeHash}", output, StringComparison.Ordinal);
    }

    [Fact]
    public async Task The_install_script_dry_run_lists_every_step_and_changes_nothing()
    {
        Assert.SkipUnless(OperatingSystem.IsWindows(), "The install script runs on Windows.");
        using var temp = new TempDirectory();
        var exe = Path.Combine(temp.Path, "ship-broker.exe");
        await File.WriteAllBytesAsync(exe, [1, 2, 3], TestContext.Current.CancellationToken);
        var hash = Convert.ToHexStringLower(System.Security.Cryptography.SHA256.HashData([1, 2, 3]));

        var (exitCode, output) = await RunInstallScriptAsync($"-Token {Token} -Version 1.2.3 -Sha256 {hash} -Source \"{exe}\" -SkipAttestation -WhatIf");

        Assert.True(exitCode == 0, output);
        Assert.Contains("SHA-256 matches", output, StringComparison.Ordinal);
        Assert.Contains("Move the current folder aside, create a new one and copy", output, StringComparison.Ordinal);
        Assert.Contains("Pair with the SHIP portal", output, StringComparison.Ordinal);
        Assert.Contains("Start the service and wait until it connects", output, StringComparison.Ordinal);
        Assert.Contains("Dry run finished. Nothing was changed.", output, StringComparison.Ordinal);
        Assert.DoesNotContain(Token, output, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(true, 1)]
    [InlineData(false, 0)]
    public async Task Run_the_way_Install_it_for_me_runs_it_a_failure_ends_with_exit_code_1_only_when_unattended(bool unattended, int expectedExitCode)
    {
        Assert.SkipUnless(OperatingSystem.IsWindows(), "The install script runs on Windows.");
        using var temp = new TempDirectory();
        var exe = Path.Combine(temp.Path, "ship-broker.exe");
        await File.WriteAllBytesAsync(exe, [1, 2, 3], TestContext.Current.CancellationToken);
        // As a script block, like the pasted command; the hash doesn't match, so the script fails inside its own catch.
        var command = $"& ([scriptblock]::Create((Get-Content -Raw -LiteralPath '{InstallScriptPath}'))) -Version 1.2.3 -Sha256 {ExeHash} -Source '{exe}' -WhatIf" +
                      (unattended ? " -Unattended" : string.Empty);

        // WinRM starts it through cmd.exe with every stream redirected.
        var start = new ProcessStartInfo("cmd.exe", "/c powershell.exe " + Ship.Portal.RemoteInstall.RemoteInstaller.PowerShellArguments(command))
        {
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
        };
        start.Environment.Remove("PSModulePath");
        using var process = Process.Start(start)!;
        process.StandardInput.Close();
        var output = process.StandardOutput.ReadToEndAsync(TestContext.Current.CancellationToken);
        var error = process.StandardError.ReadToEndAsync(TestContext.Current.CancellationToken);
        await process.WaitForExitAsync(TestContext.Current.CancellationToken);

        Assert.True(process.ExitCode == expectedExitCode, await output + await error);
        Assert.Contains("doesn't match the expected SHA-256, so nothing was installed", await output, StringComparison.Ordinal);
        Assert.DoesNotContain("CLIXML", await error, StringComparison.Ordinal);
    }

    [Fact]
    public async Task The_install_script_only_trusts_a_folder_that_nobody_but_administrators_owns_or_can_change()
    {
        Assert.SkipUnless(OperatingSystem.IsWindows(), "The install script runs on Windows.");
        using var temp = new TempDirectory();
        // Made by this (unprivileged) user: owned by them, like a folder someone created before the admin ran the installer.
        var ours = Directory.CreateDirectory(Path.Combine(temp.Path, "SHIP Broker")).FullName;
        File.WriteAllBytes(Path.Combine(ours, "ship-broker.exe"), [1]);
        // Owned by TrustedInstaller, with only SYSTEM, Administrators and TrustedInstaller able to change it.
        var system = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), "notepad.exe");

        var (exitCode, output) = await RunScriptFunctionAsync(
            "Get-UntrustedReason",
            $"'untrusted: ' + (Get-UntrustedReason '{ours}'); 'trusted: ' + (Get-UntrustedReason '{system}')");

        Assert.True(exitCode == 0, output);
        Assert.Contains($"untrusted: {ours} is owned by", output, StringComparison.Ordinal);
        Assert.Contains("trusted: " + Environment.NewLine, output + Environment.NewLine, StringComparison.Ordinal);
    }

    [Fact]
    public async Task The_install_script_counts_a_folder_it_cannot_finish_checking_as_untrusted()
    {
        Assert.SkipUnless(OperatingSystem.IsWindows(), "The install script runs on Windows.");
        var system = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), "notepad.exe");

        // Like a file that vanishes while the folder is walked.
        var (exitCode, output) = await RunScriptFunctionAsync(
            "Get-UntrustedReason",
            $"function Get-Item {{ throw 'it vanished' }}; 'reason: ' + (Get-UntrustedReason '{system}')");

        Assert.True(exitCode == 0, output);
        Assert.Contains($"reason: {system} couldn't be checked (it vanished)", output, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("$null", "disabled: ")]
    [InlineData("[pscustomobject]@{ Exists = $true; Reason = 'it is owned by someone' }", "disabled: ")]
    [InlineData("[pscustomobject]@{ Exists = $true; Reason = $null }", "started")]
    public async Task A_failed_install_restarts_the_broker_only_from_a_folder_known_to_be_trusted(string folder, string expected)
    {
        Assert.SkipUnless(OperatingSystem.IsWindows(), "The install script runs on Windows.");
        using var temp = new TempDirectory();
        var installDir = Directory.CreateDirectory(Path.Combine(temp.Path, "SHIP Broker")).FullName;
        File.WriteAllBytes(Path.Combine(installDir, "ship-broker.exe"), [1]);

        // The folder couldn't be moved aside (nothing was renamed or created) and the service was running.
        var (exitCode, output) = await RunScriptFunctionAsync(
            "Restore-PreviousInstall",
            $"$InstallDir = '{installDir}'; $ExePath = '{installDir}\\ship-broker.exe'; " +
            "function Start-Service { 'started' }; function Disable-BrokerStart($Why) { 'disabled: ' + $Why }; function Write-Info { }; " +
            $"Restore-PreviousInstall -Aside $null -Folder ({folder}) -Created $false -WasRunning $true");

        Assert.True(exitCode == 0, output);
        Assert.Contains(expected, output, StringComparison.Ordinal);
        Assert.DoesNotContain(expected == "started" ? "disabled" : "started", output, StringComparison.Ordinal);
    }

    private static string InstallScriptPath
    {
        get
        {
            for (var directory = new DirectoryInfo(AppContext.BaseDirectory); directory is not null; directory = directory.Parent)
            {
                var candidate = Path.Combine(directory.FullName, "deploy", "install-broker.ps1");
                if (File.Exists(candidate))
                {
                    return candidate;
                }
            }

            throw new FileNotFoundException("deploy/install-broker.ps1 wasn't found above the test output folder.");
        }
    }

    private static async Task<(int ExitCode, string Output)> RunInstallScriptAsync(string arguments)
    {
        // Windows PowerShell 5.1 is what a domain controller has out of the box.
        var start = new ProcessStartInfo("powershell.exe", $"-NoProfile -NonInteractive -ExecutionPolicy Bypass -File \"{InstallScriptPath}\" {arguments}")
        {
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
        };
        // A module path inherited from PowerShell 7 (when the tests are started from it) points 5.1 at modules it can't load.
        start.Environment.Remove("PSModulePath");
        using var process = Process.Start(start)!;
        var output = process.StandardOutput.ReadToEndAsync(TestContext.Current.CancellationToken);
        var error = process.StandardError.ReadToEndAsync(TestContext.Current.CancellationToken);
        await process.WaitForExitAsync(TestContext.Current.CancellationToken);
        return (process.ExitCode, await output + await error);
    }

    // Loads one function of the install script (and the script-level settings it uses) without running the script.
    private static async Task<(int ExitCode, string Output)> RunScriptFunctionAsync(string function, string command)
    {
        var script = $$"""
            $ErrorActionPreference = 'Stop'
            $ast = [Management.Automation.Language.Parser]::ParseFile('{{InstallScriptPath}}', [ref]$null, [ref]$null)
            foreach ($assignment in $ast.EndBlock.Statements | Where-Object { $_ -is [Management.Automation.Language.AssignmentStatementAst] }) {
                . ([scriptblock]::Create($assignment.Extent.Text))
            }
            foreach ($definition in $ast.FindAll({ param($node) $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq '{{function}}' }, $true)) {
                . ([scriptblock]::Create($definition.Extent.Text))
            }
            {{command}}
            """;
        var start = new ProcessStartInfo("powershell.exe", $"-NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand {Convert.ToBase64String(System.Text.Encoding.Unicode.GetBytes(script))}")
        {
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
        };
        start.Environment.Remove("PSModulePath");
        using var process = Process.Start(start)!;
        var output = process.StandardOutput.ReadToEndAsync(TestContext.Current.CancellationToken);
        var error = process.StandardError.ReadToEndAsync(TestContext.Current.CancellationToken);
        await process.WaitForExitAsync(TestContext.Current.CancellationToken);
        return (process.ExitCode, await output + await error);
    }

    private static async Task<string> RenderAsync<TComponent>(PortalFactory factory, Dictionary<string, object?> parameters)
        where TComponent : IComponent
    {
        await using var scope = factory.Services.CreateAsyncScope();
        // Components such as MudLink read the address, which a real request would have set.
        ((IHostEnvironmentNavigationManager)scope.ServiceProvider.GetRequiredService<NavigationManager>()).Initialize("http://localhost/", "http://localhost/setup");
        await using var renderer = new HtmlRenderer(scope.ServiceProvider, scope.ServiceProvider.GetRequiredService<ILoggerFactory>());
        var html = await renderer.Dispatcher.InvokeAsync(async () =>
            (await renderer.RenderComponentAsync<TComponent>(ParameterView.FromDictionary(parameters))).ToHtmlString());
        return WebUtility.HtmlDecode(html);
    }
}
