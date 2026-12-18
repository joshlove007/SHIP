using System.Buffers.Text;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text.Json;
using Ship.Channel;
using Ship.Portal.Broker;

namespace Ship.Portal.Queries;

/// <summary>
/// Download links for queries from the builder. A definition can be far longer than a URL may be, so the link carries a
/// random token instead, kept here for the admin it was made for (by SID) for <see cref="Lifetime"/>. The broker still runs
/// the query as whoever downloads it, so a token only names a definition. At most <see cref="MaxLinks"/> are kept; a new one
/// ends the oldest. Built-in and saved queries keep plain links.
/// </summary>
internal sealed class QueryExportLinks(TimeProvider timeProvider)
{
    public static readonly TimeSpan Lifetime = TimeSpan.FromMinutes(30);

    public const int MaxLinks = 1000;

    private readonly Lock _gate = new();
    private readonly Dictionary<string, Link> _links = new(StringComparer.Ordinal);

    /// <summary>The download link for <paramref name="spec"/>, made for <paramref name="user"/>.</summary>
    public string UrlFor(ClaimsPrincipal user, QuerySpec spec)
    {
        ArgumentNullException.ThrowIfNull(user);
        ArgumentNullException.ThrowIfNull(spec);
        if (spec.Custom is not { } definition)
        {
            return QueryEndpoints.ExportUrl(spec);
        }

        var owner = Owner(user) ?? string.Empty;
        var json = JsonSerializer.Serialize(definition, ChannelProtocol.JsonOptions);
        var now = timeProvider.GetUtcNow();
        lock (_gate)
        {
            RemoveExpired(now);

            // The same definition for the same admin keeps its link, so showing results again doesn't fill the store.
            var token = _links.FirstOrDefault(pair => pair.Value.Owner == owner && pair.Value.Json == json).Key;
            if (token is null)
            {
                foreach (var oldest in _links.OrderBy(pair => pair.Value.Expires).Take(Math.Max(0, _links.Count - (MaxLinks - 1))).Select(pair => pair.Key).ToList())
                {
                    _links.Remove(oldest);
                }

                token = Base64Url.EncodeToString(RandomNumberGenerator.GetBytes(32));
            }

            _links[token] = new Link(owner, json, definition, now + Lifetime);
            return QueryEndpoints.LinkUrl(token);
        }
    }

    /// <summary>The definition a link names, when it was made for <paramref name="user"/> and hasn't expired.</summary>
    public AdminCustomQuery? Find(ClaimsPrincipal user, string token)
    {
        ArgumentNullException.ThrowIfNull(user);
        lock (_gate)
        {
            RemoveExpired(timeProvider.GetUtcNow());
            return Owner(user) is { } owner && _links.TryGetValue(token, out var link) && link.Owner == owner ? link.Definition : null;
        }
    }

    private static string? Owner(ClaimsPrincipal user) => user.FindFirstValue(ClaimTypes.PrimarySid) is { Length: > 0 } sid ? sid.ToUpperInvariant() : null;

    private void RemoveExpired(DateTimeOffset now)
    {
        foreach (var expired in _links.Where(pair => pair.Value.Expires <= now).Select(pair => pair.Key).ToList())
        {
            _links.Remove(expired);
        }
    }

    private sealed record Link(string Owner, string Json, AdminCustomQuery Definition, DateTimeOffset Expires);
}
