using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Testing;
using Ship.Broker.Linux;
using Ship.Broker.Linux.Pairing;
using Ship.Channel;
using Ship.Ldap;
using Ship.Ldap.Client;
using Ship.Portal.Broker;
using Ship.Tests.Channel;
using Ship.Tests.Ldap;

namespace Ship.Tests.LinuxBroker;

/// <summary>The Linux broker against a real portal: pairing with a token from its setup page, then serving it over the channel.</summary>
public sealed class LinuxBrokerPairingTests
{
    private static async Task<(int Code, string Output, string Error)> EnrollAsync(string token, BrokerFolder folder)
    {
        using var output = new StringWriter();
        using var error = new StringWriter();
        var code = await EnrollCommand.RunAsync(token, folder, output, error, TestContext.Current.CancellationToken);
        return (code, output.ToString(), error.ToString());
    }

    [Fact]
    public async Task Enrolling_with_a_token_pairs_with_the_portal_and_saves_what_the_run_loop_needs()
    {
        var (factory, _, channelPort) = ChannelTlsTests.Start(withChannel: true);
        using var portal = factory;
        using var temp = new TempDirectory();
        var folder = new BrokerFolder(Path.Combine(temp.Path, "data"));
        var token = portal.Services.GetRequiredService<EnrollmentService>().Create(new Uri($"wss://127.0.0.1:{channelPort}{ChannelProtocol.Path}"));

        var (code, output, error) = await EnrollAsync(token.Encode(), folder);

        Assert.True(code == 0, error);
        Assert.Contains("Paired", output, StringComparison.Ordinal);
        var settings = BrokerSettings.Load(folder)!;
        Assert.Equal(token.PortalFingerprint, settings.PortalFingerprint);
        using var identity = new BrokerIdentity(folder).Find(settings.CertificateThumbprint);
        Assert.NotNull(identity);
        Assert.True(portal.Services.GetRequiredService<BrokerTrustStore>().IsTrusted(CertificateFingerprint.Of(identity)));
        if (!OperatingSystem.IsWindows())
        {
            Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite, File.GetUnixFileMode(new BrokerIdentity(folder).Path));
            Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite, File.GetUnixFileMode(folder.BrokerSettingsPath));
        }
    }

    [Fact]
    public async Task A_token_that_is_not_a_token_or_has_a_wrong_code_does_not_pair()
    {
        var (factory, _, channelPort) = ChannelTlsTests.Start(withChannel: true);
        using var portal = factory;
        using var temp = new TempDirectory();
        var folder = new BrokerFolder(Path.Combine(temp.Path, "data"));
        var good = portal.Services.GetRequiredService<EnrollmentService>().Create(new Uri($"wss://127.0.0.1:{channelPort}{ChannelProtocol.Path}"));

        var (notAToken, _, notAError) = await EnrollAsync("hello", folder);
        var (wrongCode, _, wrongError) = await EnrollAsync((good with { Code = "wrong" }).Encode(), folder);

        Assert.Equal(1, notAToken);
        Assert.Contains("isn't a SHIP enrollment token", notAError, StringComparison.Ordinal);
        Assert.Equal(2, wrongCode);
        Assert.Contains("Pairing failed", wrongError, StringComparison.Ordinal);
        Assert.Null(BrokerSettings.Load(folder));
        Assert.Null(portal.Services.GetRequiredService<BrokerTrustStore>().Current);
    }

    [Fact]
    public async Task A_running_broker_connects_after_pairing_and_the_portal_signs_someone_in_through_it()
    {
        var ct = TestContext.Current.CancellationToken;
        var (factory, _, channelPort) = ChannelTlsTests.Start(withChannel: true);
        using var portal = factory;
        using var temp = new TempDirectory();
        var folder = new BrokerFolder(Path.Combine(temp.Path, "data"));
        folder.Ensure();
        File.WriteAllText(folder.PolicyPath, """{ "Admin": { "Group": "SHIP Admins" } }""");
        var server = LdapBroker.Sample(DirectoryFlavor.Samba);
        var logs = new FakeLogCollector();
        var builder = Host.CreateEmptyApplicationBuilder(new HostApplicationBuilderSettings());
        builder.Logging.AddProvider(new FakeLoggerProvider(logs));
        builder.Services.AddSingleton<ILdapConnector>(server);
        using var policyFile = BrokerPolicyFile.For(folder);
        BrokerHost.AddBroker(builder, folder, server.Settings, new BindPasswordFile(Path.Combine(temp.Path, "no-such-password")), policyFile);
        using var host = builder.Build();
        await host.StartAsync(ct);
        try
        {
            // Not paired yet: it says so (event 3002) and waits.
            await WaitAsync(() => logs.GetSnapshot().Any(record => record.Id.Id == 3002), "event 3002 (not paired yet)");

            var token = portal.Services.GetRequiredService<EnrollmentService>().Create(new Uri($"wss://127.0.0.1:{channelPort}{ChannelProtocol.Path}"));
            var (code, _, error) = await EnrollAsync(token.Encode(), folder);
            Assert.True(code == 0, error);

            var hub = portal.Services.GetRequiredService<BrokerHub>();
            await WaitAsync(() => hub.Status.IsConnected, "the broker connecting", BrokerService.NotEnrolledPollInterval + TimeSpan.FromSeconds(15));
            Assert.Equal(server.Settings.Server, hub.Status.Hello!.MachineName);
            Assert.Equal(BrokerInfo.Version, hub.Status.Hello.BrokerVersion);

            var response = await hub.SendAsync(
                BrokerOperations.SignInWithPassword, new PasswordSignInRequest("jordan.langley", LdapBroker.Password, "portal-session-0123456789"), ct);

            Assert.True(response.Success, response.ErrorMessage);
            Assert.Equal("jordan.langley", response.PayloadAs<SignInResult>()!.Account.SamAccountName);
        }
        finally
        {
            await host.StopAsync(CancellationToken.None);
        }

        static async Task WaitAsync(Func<bool> condition, string what, TimeSpan? timeout = null)
        {
            var deadline = DateTime.UtcNow + (timeout ?? TimeSpan.FromSeconds(10));
            while (!condition())
            {
                Assert.True(DateTime.UtcNow < deadline, $"Timed out waiting for {what}.");
                await Task.Delay(50, TestContext.Current.CancellationToken);
            }
        }
    }
}
