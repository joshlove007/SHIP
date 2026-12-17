using Microsoft.Extensions.Time.Testing;
using Ship.Channel;

namespace Ship.Tests.Channel;

public class ReplayGuardTests
{
    private readonly FakeTimeProvider _time = new(new DateTimeOffset(2026, 12, 17, 12, 0, 0, TimeSpan.Zero));

    private BrokerRequest Request(TimeSpan issuedOffset, TimeSpan lifetime, Guid? id = null)
    {
        var issued = _time.GetUtcNow() + issuedOffset;
        return new BrokerRequest(id ?? Guid.NewGuid(), BrokerOperations.Ping, issued, issued + lifetime);
    }

    [Fact]
    public void Accepts_a_fresh_request_once()
    {
        var guard = new ReplayGuard(_time);
        var request = Request(TimeSpan.Zero, TimeSpan.FromSeconds(30));

        Assert.True(guard.TryAccept(request, out _));
        Assert.False(guard.TryAccept(request, out var reason));
        Assert.Contains("already", reason, StringComparison.Ordinal);
    }

    [Fact]
    public void Rejects_an_expired_request()
    {
        var guard = new ReplayGuard(_time);

        Assert.False(guard.TryAccept(Request(TimeSpan.FromMinutes(-10), TimeSpan.FromMinutes(1)), out _));
    }

    [Fact]
    public void Tolerates_small_clock_differences_but_not_requests_from_the_future()
    {
        var guard = new ReplayGuard(_time);

        Assert.True(guard.TryAccept(Request(TimeSpan.FromMinutes(1), TimeSpan.FromSeconds(30)), out _));
        Assert.False(guard.TryAccept(Request(TimeSpan.FromMinutes(5), TimeSpan.FromSeconds(30)), out _));
    }

    [Fact]
    public void Rejects_requests_that_would_stay_valid_too_long_or_have_no_id()
    {
        var guard = new ReplayGuard(_time);

        Assert.False(guard.TryAccept(Request(TimeSpan.Zero, TimeSpan.FromHours(1)), out _));
        Assert.False(guard.TryAccept(Request(TimeSpan.Zero, TimeSpan.Zero), out _));
        Assert.False(guard.TryAccept(Request(TimeSpan.Zero, TimeSpan.FromSeconds(30), Guid.Empty), out _));
    }

    [Fact]
    public void Still_rejects_a_replay_after_old_ids_are_pruned()
    {
        var guard = new ReplayGuard(_time);
        var request = Request(TimeSpan.Zero, TimeSpan.FromSeconds(30));
        Assert.True(guard.TryAccept(request, out _));

        _time.Advance(TimeSpan.FromMinutes(10));
        guard.TryAccept(Request(TimeSpan.Zero, TimeSpan.FromSeconds(30)), out _);

        Assert.False(guard.TryAccept(request, out _));
    }
}
