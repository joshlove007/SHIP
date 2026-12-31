using System.Text.Json;
using Microsoft.Extensions.Logging;
using Ship.Broker.Core.Notifications;

namespace Ship.Broker.Core.Authenticator;

/// <summary>Where <see cref="InviteEnrollments"/> are kept between restarts (<c>invites.json</c>).</summary>
public sealed record InviteEnrollmentStore(IReminderStateStore State);

/// <summary>
/// Accounts whose password was just set with an invite: their next sign-in sets up an authenticator app, whether or not the
/// policy requires one of them. Kept for <see cref="Lifetime"/>, across broker restarts.
/// </summary>
public sealed partial class InviteEnrollments(TimeProvider timeProvider, InviteEnrollmentStore store, ILogger<InviteEnrollments> logger)
{
    public static readonly TimeSpan Lifetime = TimeSpan.FromDays(7);

    private readonly Lock _gate = new();
    private Dictionary<string, DateTimeOffset>? _until;

    public void Add(string sid)
    {
        lock (_gate)
        {
            var until = Load();
            var now = timeProvider.GetUtcNow();
            foreach (var expired in until.Where(entry => entry.Value <= now).Select(entry => entry.Key).ToList())
            {
                until.Remove(expired);
            }

            until[sid] = now + Lifetime;
            Save(until);
        }
    }

    public bool Includes(string sid)
    {
        lock (_gate)
        {
            return Load().TryGetValue(sid, out var until) && until > timeProvider.GetUtcNow();
        }
    }

    public void Remove(string sid)
    {
        lock (_gate)
        {
            var until = Load();
            if (until.Remove(sid))
            {
                Save(until);
            }
        }
    }

    // A file that can't be read is tried again next time, and what's added meanwhile is still remembered in memory.
    private Dictionary<string, DateTimeOffset> Load()
    {
        if (_until is not null)
        {
            return _until;
        }

        try
        {
            var saved = store.State.Read() is { Length: > 0 } text ? JsonSerializer.Deserialize<Dictionary<string, DateTimeOffset>>(text) : null;
            return _until = new Dictionary<string, DateTimeOffset>(saved ?? [], StringComparer.OrdinalIgnoreCase);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException)
        {
            LogUnusable(logger, ex);
            return _until = new Dictionary<string, DateTimeOffset>(StringComparer.OrdinalIgnoreCase);
        }
    }

    private void Save(Dictionary<string, DateTimeOffset> until)
    {
        try
        {
            store.State.Write(JsonSerializer.Serialize(until));
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            LogUnusable(logger, ex);
        }
    }

    [LoggerMessage(EventId = 7027, Level = LogLevel.Error, Message = "invites.json can't be used, so who still has to set up an authenticator app after an invite may be lost at the next restart.")]
    private static partial void LogUnusable(ILogger logger, Exception exception);
}
