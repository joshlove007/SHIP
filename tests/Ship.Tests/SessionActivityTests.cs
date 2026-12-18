using Microsoft.Extensions.Time.Testing;
using Ship.Portal.Auth;

namespace Ship.Tests.Hosting;

public class SessionActivityTests
{
    private readonly FakeTimeProvider _time = new(new DateTimeOffset(2026, 12, 17, 12, 0, 0, TimeSpan.Zero));

    [Fact]
    public void Sessions_stay_active_while_used_and_end_when_idle_or_ended()
    {
        var activity = new SessionActivity(_time);
        activity.Start("a");
        activity.Start("b");

        _time.Advance(TimeSpan.FromMinutes(25));
        activity.Touch("a");
        _time.Advance(TimeSpan.FromMinutes(10));

        Assert.True(activity.IsActive("a"));
        Assert.False(activity.IsActive("b"));

        activity.End("a");
        activity.Touch("a");
        Assert.False(activity.IsActive("a"));
        Assert.False(activity.IsActive(null));
    }

    [Fact]
    public void Sessions_the_portal_has_never_seen_are_not_active_even_after_a_touch()
    {
        // After a portal restart nothing is known, so old cookies stop working instead of coming back to life.
        var activity = new SessionActivity(_time);

        activity.Touch("from-before-restart");

        Assert.False(activity.IsActive("from-before-restart"));
    }
}