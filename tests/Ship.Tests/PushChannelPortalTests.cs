using System.Net;
using Microsoft.Extensions.DependencyInjection;
using Ship.Broker.Core.PushChannels;
using Ship.Channel;
using Ship.Portal.Broker;
using Ship.Tests.Broker;
using Ship.Tests.Hosting;

namespace Ship.Tests;

public sealed class PushChannelPortalTests : IDisposable
{
    private const string PortalSession = "portal-session-0123456789";
    private readonly FakePush _push = new();

    private static readonly Dictionary<string, string?> Policy = new()
    {
        ["Recovery:Enabled"] = "true",
        ["Recovery:EmailCode"] = "Off",
        ["Recovery:PushCode"] = "Required",
        ["PushChannels:NtfyEnabled"] = "true",
    };

    public void Dispose() => _push.Dispose();

    [Fact]
    public async Task A_code_from_the_push_channel_resets_the_password_through_the_portal()
    {
        IServiceProvider? broker = null;
        await using var portal = await PortalWithBroker.StartAsync(policy: Policy, brokerServices: _push.Register, brokerBuilt: provider => broker = provider);
        var ct = TestContext.Current.CancellationToken;
        Assert.True(await broker!.GetRequiredService<PushDestinations>().SaveAsync(
            FakeDirectory.Jordan,
            new PushDestination(PushChannelKind.Ntfy, "jordan-codes-7f3k2q9x", DateTimeOffset.UtcNow, PushSecrets.Endpoint(PushChannelKind.Ntfy, new PushChannelsPolicy())),
            ct));
        var recovery = portal.Factory.Services.GetRequiredService<RecoveryClient>();

        var started = await recovery.StartAsync("203.0.113.5", "jordan.langley", PortalSession, await Proof(portal), ct);
        var pushed = await recovery.StartAsync("203.0.113.5", "jordan.langley", PortalSession, await Proof(portal), ct, RecoveryCodeVia.Push);
        var call = await _push.NextAsync();
        var verified = await recovery.VerifyAsync("203.0.113.5", "jordan.langley", FakePush.CodeIn(call), PortalSession, ct, RecoveryCodeVia.Push);
        var reset = await recovery.ResetAsync("203.0.113.5", verified.Value!.ResetToken!, PortalSession, "Brand-New-Secret-42", ct);

        Assert.True(started.Value!.PushOffered);
        Assert.False(started.Value.CodeOffered);
        Assert.Equal(new Uri("https://ntfy.sh/jordan-codes-7f3k2q9x"), call.Uri);
        Assert.Equal("jordan.langley", reset.Value?.SamAccountName);
        Assert.NotNull(pushed.Value);
    }

    [Fact]
    public async Task My_profile_offers_the_push_channels_that_are_on()
    {
        await using var portal = await PortalWithBroker.StartAsync(policy: Policy, brokerServices: _push.Register);
        using var browser = portal.CreateBrowser();
        var ct = TestContext.Current.CancellationToken;

        using var signIn = await PortalWithBroker.PostSignInAsync(browser, "jordan.langley", FakeDirectory.Password, "/me");
        var page = WebUtility.HtmlDecode(await browser.GetStringAsync(new Uri("/me", UriKind.Relative), ct));

        Assert.Contains("Push notifications", page, StringComparison.Ordinal);
        Assert.Contains("through ntfy", page, StringComparison.Ordinal);
    }

    private static Task<Ship.Portal.BotCheck.BotCheckProof> Proof(PortalWithBroker portal) =>
        BotCheckSolver.SolveAsync(portal, Ship.Portal.BotCheck.BotCheckPurpose.Recovery, "203.0.113.5");
}
