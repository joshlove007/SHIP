using Microsoft.Extensions.DependencyInjection;
using Ship.Portal.Broker;
using Ship.Portal.RemoteInstall;

namespace Ship.Tests.RemoteInstall;

/// <summary>
/// Not a test: serves an unpaired portal on http://127.0.0.1:5400 (or $SHIP_DEV_PORT) for clicking through setup, including
/// "Install it for me" against a pretend domain controller. Run it with
/// <c>dotnet test --project tests/Ship.Tests -- --filter-class "*SetupHarness*" --explicit only</c> and stop it with Ctrl+C.
/// The setup code is written to %TEMP%\ship-dev-setup-code.txt. Domain controllers: any name shows an HTTPS certificate to
/// confirm; names starting with "http" have no HTTPS listener (allow HTTP to go on); names starting with "fail" refuse the
/// password; names starting with "error" run an installer that fails.
/// </summary>
public class SetupHarness
{
    [Fact(Explicit = true)]
    public async Task Serve_the_setup_page_with_a_pretend_domain_controller()
    {
        var port = int.TryParse(Environment.GetEnvironmentVariable("SHIP_DEV_PORT"), out var configured) ? configured : 5400;
        using var factory = new PortalFactory(
            ("Ship:Hosting:HttpPort", port.ToString(System.Globalization.CultureInfo.InvariantCulture)),
            ("Ship:Broker:ChannelPort", (port + 1).ToString(System.Globalization.CultureInfo.InvariantCulture)),
            ("Ship:Hosting:ListenAddress", "127.0.0.1"),
            ("Ship:BrokerRelease:Version", "1.2.3"),
            ("Ship:BrokerRelease:Sha256", new string('1', 64)),
            ("Ship:BrokerRelease:ScriptSha256", new string('2', 64)))
        {
            TestServices = services => services.AddSingleton<IWinRmConnector>(new PretendDomainController()),
        };
        factory.UseKestrel();
        factory.StartServer();
        var code = factory.Services.GetRequiredService<SetupCodeService>().Reopen();
        await File.WriteAllTextAsync(Path.Combine(Path.GetTempPath(), "ship-dev-setup-code.txt"), code, TestContext.Current.CancellationToken);
        await Task.Delay(Timeout.Infinite, TestContext.Current.CancellationToken);
    }

    private sealed class PretendDomainController : IWinRmConnector
    {
        public Task<HttpsProbe> ProbeHttpsAsync(string host, CancellationToken cancellationToken) => Task.FromResult(
            host.StartsWith("http", StringComparison.OrdinalIgnoreCase)
                ? new HttpsProbe(false, null, false, "Connection refused")
                : new HttpsProbe(true, new ServerCertificate($"CN={host}", "CN=Example Issuing CA, DC=example, DC=local",
                    DateTimeOffset.UtcNow.AddMonths(-2), DateTimeOffset.UtcNow.AddMonths(10),
                    "3F2A9C0D5B7E1468A0C3D5E7F9B1D3F5A7C9E1B3", "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"),
                    false, "it isn't issued by a certificate authority this portal trusts"));

        public IWinRmTransport Connect(WinRmTarget target, RemoteCredential credential)
        {
            if (target.Host.StartsWith("fail", StringComparison.OrdinalIgnoreCase))
            {
                return new FakeWinRm { CreateFault = "Access is denied." };
            }

            var delay = TimeSpan.FromMilliseconds(700);
            return target.Host.StartsWith("error", StringComparison.OrdinalIgnoreCase)
                ? new FakeWinRm(
                    new FakeWinRm.Step(Stdout: "\r\n==> Installing SHIP broker 1.2.3\r\n"),
                    new FakeWinRm.Step(Stdout: "    Downloading https://github.com/joshlove007/SHIP/releases/download/v1.2.3/ship-broker.exe\r\n"),
                    new FakeWinRm.Step(Stderr: "Couldn't download https://github.com/joshlove007/SHIP/releases/download/v1.2.3/ship-broker.exe (The remote name could not be resolved). Check that this server can reach github.com over HTTPS.\r\n", ExitCode: 1))
                { ReceiveDelay = delay }
                : new FakeWinRm(
                    new FakeWinRm.Step(Stdout: "\r\n==> Installing SHIP broker 1.2.3\r\n"),
                    new FakeWinRm.Step(Stdout: "    Downloading https://github.com/joshlove007/SHIP/releases/download/v1.2.3/ship-broker.exe\r\n"),
                    new FakeWinRm.Step(TimedOut: true),
                    new FakeWinRm.Step(Stdout: "\r\n==> Checking ship-broker.exe\r\n    SHA-256 matches: 1111111111111111111111111111111111111111111111111111111111111111\r\n"),
                    new FakeWinRm.Step(Stdout: "\r\n==> Installing the service\r\n    Created the SHIP Broker service.\r\n\r\n==> Pairing with the SHIP portal\r\nPaired.\r\n"),
                    new FakeWinRm.Step(Stdout: "\r\n==> Starting the broker\r\n    Waiting for the broker to connect to the portal...\r\n"),
                    new FakeWinRm.Step(Stdout: "\r\nDone. SHIP broker 1.2.3 is running and connected to the SHIP portal.\r\n", ExitCode: 0))
                { ReceiveDelay = delay };
        }
    }
}
