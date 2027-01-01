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
    public async Task Every_page_of_the_portal_shares_them()
    {
        await using var portal = await PortalWithBroker.StartAsync();
        using var first = portal.Factory.Services.CreateScope();
        using var second = portal.Factory.Services.CreateScope();

        Assert.Same(first.ServiceProvider.GetRequiredService<FramedConfirmations>(), second.ServiceProvider.GetRequiredService<FramedConfirmations>());
    }
}
