using System.Text;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Testing;
using Microsoft.Extensions.Time.Testing;
using Ship.Portal.Broker;
using Ship.Portal.RemoteInstall;

namespace Ship.Tests.RemoteInstall;

public sealed class RemoteInstallerTests : IDisposable
{
    private const string Password = "Correct-Horse-9";
    private const string ExeHash = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    private const string ScriptHash = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";

    private static readonly ServerCertificate Certificate = new(
        "CN=dc01.example.test", "CN=Example Issuing CA", new DateTimeOffset(2026, 1, 1, 0, 0, 0, TimeSpan.Zero),
        new DateTimeOffset(2028, 1, 1, 0, 0, 0, TimeSpan.Zero), "A1B2C3D4E5F60718293A4B5C6D7E8F9012345678", new string('a', 64));

    private readonly FakeTimeProvider _time = new(new DateTimeOffset(2026, 12, 18, 9, 0, 0, TimeSpan.Zero));
    private readonly FakeLogCollector _logs = new();
    private readonly FakeConnector _connector = new();
    private readonly List<(string Key, string Value)> _settings =
    [
        ("Ship:BrokerRelease:Version", "1.2.3"),
        ("Ship:BrokerRelease:Sha256", ExeHash),
        ("Ship:BrokerRelease:ScriptSha256", ScriptHash),
    ];

    private PortalFactory? _factory;

    private PortalFactory Factory => _factory ??= new PortalFactory([.. _settings])
    {
        TestServices = services =>
        {
            services.AddSingleton<IWinRmConnector>(_connector);
            services.AddSingleton<TimeProvider>(_time);
            services.AddSingleton<ILoggerProvider>(new FakeLoggerProvider(_logs));
        },
    };

    private RemoteInstaller Installer => Factory.Services.GetRequiredService<RemoteInstaller>();

    private string Token => Factory.Services.GetRequiredService<EnrollmentService>().Create(new Uri("wss://10.0.0.5:8443/broker/channel")).Encode();

    [Fact]
    public async Task It_installs_over_https_with_the_pinned_command_and_shows_what_the_installer_prints()
    {
        _connector.Probe = new HttpsProbe(true, Certificate, Trusted: true, null);
        _connector.WinRm = new FakeWinRm(
            new FakeWinRm.Step(Stdout: "\r\n==> Installing SHIP broker 1.2.3\r\n    SHA-256 matches"),
            new FakeWinRm.Step(Stdout: "\r\nDone. SHIP broker 1.2.3 is running and connected to the SHIP portal.\r\n", ExitCode: 0));
        var token = Token;

        var run = Start(token: token);
        await run.Finished.WaitAsync(TestContext.Current.CancellationToken);

        Assert.Equal(RemoteInstallStage.Succeeded, run.Stage);
        Assert.Equal(
            ["==> Installing SHIP broker 1.2.3", "    SHA-256 matches", "Done. SHIP broker 1.2.3 is running and connected to the SHIP portal."],
            run.Lines.Where(line => line.FromInstaller).Select(line => line.Text));
        Assert.Equal(new WinRmTarget("dc01.example.test", UseHttps: true, Certificate.Sha256), _connector.Target);
        Assert.Equal("powershell.exe", _connector.WinRm.Command);
        var script = DecodeScript(_connector.WinRm.Arguments!);
        Assert.Contains(Factory.Services.GetRequiredService<BrokerRelease>().InstallCommand(token, unattended: true), script, StringComparison.Ordinal);
        Assert.Contains($"-Token '{token}' -Unattended", script, StringComparison.Ordinal);
        Assert.Contains("exit 1", script, StringComparison.Ordinal);
        Assert.Equal(["Create", "Command", "Receive", "Receive", "Delete"], _connector.WinRm.Actions);
        Assert.True(_connector.WinRm.Disposed);
        Assert.True(_connector.Credential!.IsCleared);
        Assert.Equal(@"EXAMPLE\admin", _connector.Credential.DisplayName);
        Assert.DoesNotContain(_logs.GetSnapshot(), log => log.Message.Contains(Password, StringComparison.Ordinal) || log.Message.Contains(token, StringComparison.Ordinal));
        Assert.Contains(_logs.GetSnapshot(), log => log.Id.Id == 3302);
    }

    [Fact]
    public async Task An_untrusted_certificate_is_used_only_after_the_admin_confirms_exactly_that_one()
    {
        _connector.Probe = new HttpsProbe(true, Certificate, Trusted: false, "it isn't issued by a certificate authority this portal trusts");

        var run = Start();
        await WaitForAsync(run, RemoteInstallStage.ConfirmCertificate);

        Assert.Same(Certificate, run.Certificate);
        Assert.False(run.ConfirmCertificate(new string('b', 64)));
        Assert.Null(_connector.Target);
        Assert.True(run.ConfirmCertificate(Certificate.Sha256));
        await run.Finished.WaitAsync(TestContext.Current.CancellationToken);

        Assert.Equal(RemoteInstallStage.Succeeded, run.Stage);
        Assert.Equal(Certificate.Sha256, _connector.Target!.CertificateSha256);
        Assert.Contains(_logs.GetSnapshot(), log => log.Id.Id == 3305);
    }

    [Fact]
    public async Task Without_a_confirmation_the_password_is_dropped_after_five_minutes()
    {
        _connector.Probe = new HttpsProbe(true, Certificate, Trusted: false, "it is for a different name");
        var run = Start();
        await WaitForAsync(run, RemoteInstallStage.ConfirmCertificate);

        _time.Advance(RemoteInstaller.ConfirmTimeout);
        await run.Finished.WaitAsync(TestContext.Current.CancellationToken);

        Assert.Equal(RemoteInstallStage.Failed, run.Stage);
        Assert.Contains("Nobody confirmed the certificate", run.Error, StringComparison.Ordinal);
        Assert.Null(_connector.Target);
        Assert.Null(run.Certificate);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Http_is_used_only_when_https_is_not_there_and_the_admin_allowed_it(bool allowHttp)
    {
        _connector.Probe = new HttpsProbe(false, null, false, "Connection refused");

        var run = Start(allowHttp: allowHttp);
        await run.Finished.WaitAsync(TestContext.Current.CancellationToken);

        if (allowHttp)
        {
            Assert.Equal(RemoteInstallStage.Succeeded, run.Stage);
            Assert.Equal(new WinRmTarget("dc01.example.test", UseHttps: false, null), _connector.Target);
            Assert.True(run.UsesHttp);
            Assert.Contains(_logs.GetSnapshot(), log => log.Id.Id == 3306);
        }
        else
        {
            Assert.Equal(RemoteInstallStage.Failed, run.Stage);
            Assert.Contains("HTTPS isn't available on dc01.example.test (Connection refused)", run.Error, StringComparison.Ordinal);
            Assert.Null(_connector.Target);
        }
    }

    [Fact]
    public async Task A_refused_sign_in_ends_the_install_and_clears_the_password()
    {
        _connector.Probe = new HttpsProbe(true, Certificate, Trusted: true, null);
        _connector.Failure = new WinRmException(WinRmFailure.SignInRefused, "The domain controller didn't accept that username and password.");

        var run = Start();
        await run.Finished.WaitAsync(TestContext.Current.CancellationToken);

        Assert.Equal(RemoteInstallStage.Failed, run.Stage);
        Assert.StartsWith("The domain controller didn't accept that username and password. Use a member of Domain Admins", run.Error, StringComparison.Ordinal);
        Assert.True(_connector.Credential!.IsCleared);
    }

    [Fact]
    public async Task A_failing_installer_fails_the_install_with_its_exit_code_and_never_shows_the_token()
    {
        var token = Token;
        _connector.Probe = new HttpsProbe(true, Certificate, Trusted: true, null);
        _connector.WinRm = new FakeWinRm(new FakeWinRm.Step(Stdout: $"Pairing with {token}\r\n", Stderr: "Pairing failed: 403\r\n", ExitCode: 1));

        var run = Start(token: token);
        await run.Finished.WaitAsync(TestContext.Current.CancellationToken);

        Assert.Equal(RemoteInstallStage.Failed, run.Stage);
        Assert.Equal(1, run.ExitCode);
        Assert.Contains(run.Lines, line => line is { Text: "Pairing failed: 403", IsError: true });
        Assert.Contains(run.Lines, line => line.Text == "Pairing with SHIP1.…");
        Assert.DoesNotContain(run.Lines, line => line.Text.Contains(token, StringComparison.Ordinal));
    }

    [Fact]
    public async Task One_install_runs_at_a_time_and_cancelling_stops_the_command_on_the_DC()
    {
        _connector.Probe = new HttpsProbe(true, Certificate, Trusted: true, null);
        _connector.WinRm = new FakeWinRm { HoldReceive = new TaskCompletionSource() };
        var run = Start();
        await WaitForAsync(run, RemoteInstallStage.Installing);
        while (!_connector.WinRm.Actions.Contains("Receive"))
        {
            await Task.Delay(10, TestContext.Current.CancellationToken);
        }

        Assert.Null(Installer.TryStart(Request(), out var problem));
        Assert.Equal("An install is already running. Wait for it to finish or cancel it.", problem);

        run.Cancel();
        await run.Finished.WaitAsync(TestContext.Current.CancellationToken);

        Assert.Equal(RemoteInstallStage.Cancelled, run.Stage);
        Assert.Contains("Signal", _connector.WinRm.Actions);
        Assert.Equal("Delete", _connector.WinRm.Actions[^1]);
        Assert.True(_connector.Credential!.IsCleared);
        _connector.WinRm = new FakeWinRm();
        await Start().Finished.WaitAsync(TestContext.Current.CancellationToken);
    }

    [Theory]
    [InlineData("dc01.example.test;calc", @"EXAMPLE\admin", Password, "Enter the domain controller's DNS name")]
    [InlineData("https://dc01.example.test", @"EXAMPLE\admin", Password, "Enter the domain controller's DNS name")]
    [InlineData("", @"EXAMPLE\admin", Password, "Enter the domain controller's DNS name")]
    [InlineData("dc01.example.test", "admin", Password, "Enter the username as DOMAIN\\username or username@domain.")]
    [InlineData("dc01.example.test", @"EXAMPLE\ad\min", Password, "Enter the username as DOMAIN\\username or username@domain.")]
    [InlineData("dc01.example.test", "admin@example.test", "", "Enter the password.")]
    public void Requests_are_checked_before_anything_connects(string host, string account, string password, string expected)
    {
        var run = Installer.TryStart(Request(host, account, password), out var problem);

        Assert.Null(run);
        Assert.StartsWith(expected, problem, StringComparison.Ordinal);
        Assert.Equal(0, _connector.Probes);
        Assert.Contains(_logs.GetSnapshot(), log => log.Id.Id == 3307);
    }

    [Fact]
    public void Nothing_is_installed_once_a_broker_is_paired_or_without_a_pairing_command()
    {
        Assert.Null(Installer.TryStart(Request(token: "SHIP1.x'; Remove-Item C:\\ -Recurse; '"), out var problem));
        Assert.Equal("Create the pairing command first.", problem);

        var token = Token;
        Factory.Services.GetRequiredService<BrokerTrustStore>().Trust(new string('c', 64), _time.GetUtcNow());

        Assert.Null(Installer.TryStart(Request(token: token), out problem));
        Assert.Equal("A broker is already paired with this portal.", problem);
        Assert.Equal(0, _connector.Probes);
    }

    [Fact]
    public async Task Installing_a_broker_for_you_and_switching_to_direct_LDAP_never_happen_together()
    {
        var ct = TestContext.Current.CancellationToken;
        var enrollment = Factory.Services.GetRequiredService<EnrollmentService>();
        var ldap = Factory.Services.GetRequiredService<Ship.Portal.DirectLdap.DirectLdapSetupService>();
        var settings = new Ship.Ldap.LdapConnectionSettings { Server = "dc01.example.test", BaseDn = "DC=example,DC=test", BindDn = "CN=svc-ship,DC=example,DC=test" };
        _connector.Probe = new HttpsProbe(true, Certificate, Trusted: true, null);
        _connector.WinRm = new FakeWinRm { HoldReceive = new TaskCompletionSource() };

        // While SHIP installs a broker for you, setup can't switch to direct LDAP, and the install's pairing code stays valid.
        var run = Start();
        await WaitForAsync(run, RemoteInstallStage.Installing);
        var refused = await ldap.UseAsync(settings, null, "192.0.2.10", Factory.Services.GetRequiredService<SetupCodeService>().CurrentGeneration, ct);

        Assert.False(refused.Succeeded);
        Assert.Contains("installing the broker", refused.Problem, StringComparison.Ordinal);
        Assert.False(enrollment.IsBlocked);
        Assert.NotNull(enrollment.PendingUntil);

        run.Cancel();
        await run.Finished.WaitAsync(ct);

        // Once direct LDAP is being set up (pairing is blocked), nothing is installed for you.
        var token = Token;
        enrollment.Block();
        var probes = _connector.Probes;

        Assert.Null(Installer.TryStart(Request(token: token), out var problem));
        Assert.Contains("direct LDAP", problem, StringComparison.Ordinal);
        Assert.Equal(probes, _connector.Probes);
    }

    [Fact]
    public void A_page_unlocked_with_an_older_setup_code_installs_nothing()
    {
        var codes = Factory.Services.GetRequiredService<SetupCodeService>();
        var old = codes.CurrentGeneration;
        var token = Token;
        // An admin unpaired a broker (or turned direct LDAP off) meanwhile, so there's a new setup code.
        codes.ReopenInLogOnly();

        Assert.Null(Installer.TryStart(Request(token: token) with { UnlockedWith = old }, out var problem));
        Assert.Contains("setup code has changed", problem, StringComparison.Ordinal);
        Assert.Equal(0, _connector.Probes);
    }

    [Theory]
    [InlineData(false, "true")]
    [InlineData(true, "false")]
    public void It_is_only_offered_by_a_portal_built_from_a_release_with_it_turned_on(bool release, string enabled)
    {
        if (!release)
        {
            _settings.Clear();
        }

        _settings.Add(("Ship:RemoteInstall:Enabled", enabled));

        Assert.False(Installer.IsAvailable);
        Assert.Null(Installer.TryStart(Request(), out var problem));
        Assert.StartsWith("Installing for you isn't available", problem, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(@"EXAMPLE\admin", "admin", "EXAMPLE")]
    [InlineData(@"example.local\Jane Admin", "Jane Admin", "example.local")]
    [InlineData("admin@example.local", "admin@example.local", null)]
    public void Accounts_are_read_as_a_domain_and_a_name_or_a_user_principal_name(string account, string userName, string? domain)
    {
        Assert.True(RemoteCredential.TryCreate(account, Password, out var credential, out _));
        using (credential)
        {
            var network = credential!.ToNetworkCredential();
            Assert.Equal(userName, network.UserName);
            Assert.Equal(domain ?? string.Empty, network.Domain);
            Assert.Equal(Password, network.Password);
            Assert.DoesNotContain(Password, credential.ToString(), StringComparison.Ordinal);
        }

        Assert.Throws<ObjectDisposedException>(() => credential.ToNetworkCredential());
    }

    [Theory]
    [InlineData("dc01", true)]
    [InlineData("dc01.example.local", true)]
    [InlineData("192.168.1.10", true)]
    [InlineData("fe80::1", true)]
    [InlineData("fe80::1%3", false)]
    [InlineData("0x7f.1", false)]
    [InlineData("dc01.example.local.", false)]
    [InlineData("-dc01", false)]
    [InlineData("dc01/wsman", false)]
    [InlineData("dc01 example", false)]
    public void Only_plain_host_names_and_addresses_are_accepted(string host, bool valid) =>
        Assert.Equal(valid, WinRmTarget.IsValidHost(host));

    public void Dispose() => _factory?.Dispose();

    private RemoteInstallRun Start(bool allowHttp = false, string? token = null)
    {
        var run = Installer.TryStart(Request(allowHttp: allowHttp, token: token), out var problem);
        Assert.True(run is not null, problem);
        return run;
    }

    private RemoteInstallRequest Request(string host = "dc01.example.test", string account = @"EXAMPLE\admin", string password = Password, bool allowHttp = false, string? token = null) =>
        new(host, account, password, allowHttp, token ?? Token, "192.0.2.10", Factory.Services.GetRequiredService<SetupCodeService>().CurrentGeneration);

    private static string DecodeScript(string arguments)
    {
        const string Start = "FromBase64String('";
        Assert.StartsWith("-NoProfile -NonInteractive -ExecutionPolicy Bypass -Command \"& ([scriptblock]::Create(", arguments, StringComparison.Ordinal);
        var start = arguments.IndexOf(Start, StringComparison.Ordinal) + Start.Length;
        return Encoding.Unicode.GetString(Convert.FromBase64String(arguments[start..arguments.IndexOf('\'', start)]));
    }

    private static async Task WaitForAsync(RemoteInstallRun run, RemoteInstallStage stage)
    {
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(TestContext.Current.CancellationToken);
        timeout.CancelAfter(TimeSpan.FromSeconds(10));
        while (run.Stage != stage)
        {
            Assert.False(run.IsFinished, $"The run finished ({run.Stage}: {run.Error}) instead of reaching {stage}.");
            await Task.Delay(10, timeout.Token);
        }
    }

    private sealed class FakeConnector : IWinRmConnector
    {
        public HttpsProbe Probe { get; set; } = new(false, null, false, "no answer");

        public FakeWinRm WinRm { get; set; } = new();

        public WinRmException? Failure { get; set; }

        public int Probes { get; private set; }

        public WinRmTarget? Target { get; private set; }

        public RemoteCredential? Credential { get; private set; }

        public Task<HttpsProbe> ProbeHttpsAsync(string host, CancellationToken cancellationToken)
        {
            Probes++;
            return Task.FromResult(Probe);
        }

        public IWinRmTransport Connect(WinRmTarget target, RemoteCredential credential)
        {
            Target = target;
            Credential = credential;
            return Failure is { } failure ? new FailingTransport(failure) : WinRm;
        }
    }

    private sealed class FailingTransport(WinRmException failure) : IWinRmTransport
    {
        public Task<WinRmReply> SendAsync(string envelope, CancellationToken cancellationToken) => Task.FromException<WinRmReply>(failure);

        public ValueTask DisposeAsync() => ValueTask.CompletedTask;
    }
}
