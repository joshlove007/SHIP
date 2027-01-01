using System.Collections.Concurrent;

namespace Ship.Portal.Embedding;

/// <summary>
/// When a code given inside a home portal's frame stops counting (<see cref="FramedStepUp.Window"/>), per SHIP session and
/// host, so it holds across that host's cards and reloads rather than only the one page it was typed in (SH-30). Nothing
/// here unlocks anything the broker checks; it only spares asking again in the frame.
/// </summary>
internal sealed class FramedConfirmations(TimeProvider time)
{
    private readonly ConcurrentDictionary<(string Session, string Host), DateTimeOffset> _until = new();

    public DateTimeOffset Until(string? session, string? host) =>
        session is { Length: > 0 } && host is { Length: > 0 } && _until.TryGetValue((session, host), out var until) ? until : DateTimeOffset.MinValue;

    public void Confirmed(string? session, string? host, DateTimeOffset until)
    {
        if (session is not { Length: > 0 } || host is not { Length: > 0 })
        {
            return;
        }

        _until[(session, host)] = until;
        // Old entries go as new ones come, so the map never outgrows the sessions confirming now.
        var now = time.GetUtcNow();
        foreach (var entry in _until)
        {
            if (entry.Value < now)
            {
                _until.TryRemove(entry);
            }
        }
    }
}
