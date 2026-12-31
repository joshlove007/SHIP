using System.Collections.Concurrent;
using System.Security.Claims;
using System.Text.Json;

namespace Ship.Portal.Components.Admin;

/// <summary>
/// What an admin had typed into a form when it had to send them through sign-in again, kept briefly so the form comes back
/// as it was (see <see cref="AdminPageBase"/>). Held in memory only, for the one admin and the one page address, for
/// <see cref="Lifetime"/>. Callers leave passwords out: the sign-in round trip is no reason to keep one.
/// </summary>
public sealed class WizardDrafts(TimeProvider time)
{
    public static readonly TimeSpan Lifetime = TimeSpan.FromMinutes(30);

    private const int MaxDrafts = 200;
    private const int MaxLength = 100_000;

    private readonly ConcurrentDictionary<string, (DateTimeOffset Expires, string Json)> _drafts = new(StringComparer.Ordinal);

    /// <summary>Keeps <paramref name="draft"/> for this admin and page. Nothing is kept for a draft that is too big or an unknown admin.</summary>
    public void Save<T>(ClaimsPrincipal user, string page, T draft)
    {
        if (KeyFor(user, page) is not { } key)
        {
            return;
        }

        var json = JsonSerializer.Serialize(draft);
        if (json.Length > MaxLength)
        {
            return;
        }

        var now = time.GetUtcNow();
        foreach (var old in _drafts.Where(pair => pair.Value.Expires <= now).Select(pair => pair.Key).ToList())
        {
            _drafts.TryRemove(old, out _);
        }

        if (_drafts.Count >= MaxDrafts && !_drafts.ContainsKey(key))
        {
            if (_drafts.OrderBy(pair => pair.Value.Expires).Select(pair => pair.Key).FirstOrDefault() is { } oldest)
            {
                _drafts.TryRemove(oldest, out _);
            }
        }

        _drafts[key] = (now + Lifetime, json);
    }

    /// <summary>The draft saved for this admin and page, once: it's gone after it's taken (or when it has expired). Null when there is none.</summary>
    public T? Take<T>(ClaimsPrincipal user, string page)
        where T : class
    {
        if (KeyFor(user, page) is not { } key || !_drafts.TryRemove(key, out var found) || found.Expires <= time.GetUtcNow())
        {
            return null;
        }

        try
        {
            return JsonSerializer.Deserialize<T>(found.Json);
        }
        catch (JsonException)
        {
            return null;
        }
    }

    private static string? KeyFor(ClaimsPrincipal user, string page) =>
        user.FindFirstValue(ClaimTypes.PrimarySid) is { Length: > 0 } sid ? $"{sid}|{page}" : null;
}
