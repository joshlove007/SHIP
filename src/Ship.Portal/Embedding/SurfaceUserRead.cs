using System.Security.Claims;
using Ship.Channel;
using Ship.Portal.Broker;

namespace Ship.Portal.Embedding;

/// <summary>
/// The admin.user card's directory read, started as soon as the host names the subject, at the same time as the admin
/// check, instead of after it (SH-26). The broker still decides what the person may read; the card shows the answer only
/// once the check lets it show anything. One per circuit, for one subject at a time.
/// </summary>
internal sealed class SurfaceUserRead(AdminClient admin) : IDisposable
{
    private CancellationTokenSource? _cancel;

    // The admin check said no: nothing more is read ahead, since the broker would only refuse it.
    private bool _stopped;

    private Guid? _id;
    private Task<BrokerResult<AdminUserDetails>>? _read;

    // The subject the card took last: the host naming them again reads nothing more.
    private Guid? _taken;

    /// <summary>Starts reading <paramref name="id"/>, unless that read is already under way.</summary>
    public void Start(ClaimsPrincipal user, Guid id)
    {
        if (_stopped || (_id == id && _read is not null) || _taken == id)
        {
            return;
        }

        _cancel?.Cancel();
        _cancel?.Dispose();
        _cancel = new CancellationTokenSource();
        _id = id;
        _read = admin.GetUserAsync(user, id, _cancel.Token);
    }

    /// <summary>For someone the admin check turned down: the read under way is dropped, and none is started again.</summary>
    public void Stop()
    {
        _stopped = true;
        _cancel?.Cancel();
        _id = null;
        _read = null;
    }

    public void Dispose() => _cancel?.Dispose();

    /// <summary>Whether a read is under way and not yet taken (for tests).</summary>
    internal bool Reading => _read is not null;

    /// <summary>The read started for <paramref name="id"/>, once (a later look reads again), or a new read.</summary>
    public Task<BrokerResult<AdminUserDetails>> TakeOrRead(ClaimsPrincipal user, Guid id)
    {
        _taken = id;
        if (_id == id && _read is { } started)
        {
            _id = null;
            _read = null;
            return started;
        }

        return admin.GetUserAsync(user, id, CancellationToken.None);
    }
}
