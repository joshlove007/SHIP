using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Time.Testing;
using Ship.Portal.Embedding;
using Ship.Tests.Hosting;

namespace Ship.Tests;

/// <summary>
/// A code typed in a home portal's frame holds for the window on every page of that session in that host, not only the
/// card it was typed in (SH-30: a code again for the next person's password reset).
/// </summary>
public class FramedConfirmationsTests
{
    private const string Home = "https://home.example.com";

    [Fact]
    public void A_confirmation_holds_for_the_session_in_the_same_host_only()
    {
        var time = new FakeTimeProvider(DateTimeOffset.Parse("2026-12-31T20:00:00Z", System.Globalization.CultureInfo.InvariantCulture));
        var confirmations = new FramedConfirmations(time);
        var until = time.GetUtcNow() + FramedStepUp.Window;

        confirmations.Confirmed("session-a", Home, until);

        Assert.Equal(until, confirmations.Until("session-a", Home));
        Assert.Equal(DateTimeOffset.MinValue, confirmations.Until("session-b", Home));
        Assert.Equal(DateTimeOffset.MinValue, confirmations.Until("session-a", "https://other.example.com"));
        Assert.Equal(DateTimeOffset.MinValue, confirmations.Until(null, Home));
        Assert.Equal(DateTimeOffset.MinValue, confirmations.Until("session-a", null));
    }

    [Fact]
    public void Old_confirmations_are_dropped_as_new_ones_come()
    {
        var time = new FakeTimeProvider(DateTimeOffset.Parse("2026-12-31T20:00:00Z", System.Globalization.CultureInfo.InvariantCulture));
        var confirmations = new FramedConfirmations(time);
        confirmations.Confirmed("session-a", Home, time.GetUtcNow() + FramedStepUp.Window);

        time.Advance(FramedStepUp.Window + TimeSpan.FromSeconds(1));
        confirmations.Confirmed("session-b", Home, time.GetUtcNow() + FramedStepUp.Window);

        Assert.Equal(DateTimeOffset.MinValue, confirmations.Until("session-a", Home));
        Assert.True(confirmations.Until("session-b", Home) > time.GetUtcNow());
    }

    [Fact]
    public async Task A_code_counts_in_the_page_it_was_typed_in_and_in_the_hosts_other_pages_only_when_the_host_is_known()
    {
        await using var portal = await PortalWithBroker.StartAsync();
        var person = new System.Security.Claims.ClaimsPrincipal(new System.Security.Claims.ClaimsIdentity(
            [new System.Security.Claims.Claim(Ship.Portal.Auth.ShipClaims.PortalSession, "portal-session-framed-window-01")], "test"));
        (FramedStepUp StepUp, FrameHost Host) Page(IServiceScope scope) =>
            (scope.ServiceProvider.GetRequiredService<FramedStepUp>(), scope.ServiceProvider.GetRequiredService<FrameHost>());
        var now = DateTimeOffset.UtcNow;

        // Several origins may frame it and no welcome has named the host: the code still counts in this page, as before,
        // so one action never asks for two codes; another page doesn't get it.
        using (var unknown = portal.Factory.Services.CreateScope())
        using (var otherUnknown = portal.Factory.Services.CreateScope())
        {
            var (stepUp, host) = Page(unknown);
            Assert.Null(host.Origin);
            stepUp.Record(person, now);
            Assert.True(stepUp.UntilFor(person) > now);
            Assert.Equal(DateTimeOffset.MinValue, Page(otherUnknown).StepUp.UntilFor(person));
        }

        // A known host: the next card (a new page) of the same host has it too.
        using var first = portal.Factory.Services.CreateScope();
        using var next = portal.Factory.Services.CreateScope();
        using var elsewhere = portal.Factory.Services.CreateScope();
        Page(first).Host.Start(new Ship.Portal.Components.Layout.EmbedStart(true, HostOrigin: Home));
        Page(next).Host.Start(new Ship.Portal.Components.Layout.EmbedStart(true, HostOrigin: Home));
        Page(elsewhere).Host.Start(new Ship.Portal.Components.Layout.EmbedStart(true, HostOrigin: "https://other.example.com"));
        Page(first).StepUp.Record(person, now);

        Assert.True(Page(next).StepUp.UntilFor(person) > now);
        Assert.Equal(DateTimeOffset.MinValue, Page(elsewhere).StepUp.UntilFor(person));
    }

    [Fact]
    public async Task Every_page_of_the_portal_shares_them()
    {
        await using var portal = await PortalWithBroker.StartAsync();
        using var first = portal.Factory.Services.CreateScope();
        using var second = portal.Factory.Services.CreateScope();

        Assert.Same(first.ServiceProvider.GetRequiredService<FramedConfirmations>(), second.ServiceProvider.GetRequiredService<FramedConfirmations>());
    }
}
