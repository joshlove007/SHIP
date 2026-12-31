using System.Security.Cryptography;
using System.Text;
using Ship.Broker.Core.Oidc;

namespace Ship.Broker.Core.DirectoryFeed;

/// <summary>
/// What one app may see in the directory feed: the people who may sign in to it (its <c>AllowedGroups</c>) and the groups in its
/// <c>GroupClaimFilter</c>, the same two settings its sign-in uses, so the feed and the sign-in can't disagree. A change to either
/// is a different arrangement (<see cref="Fingerprint"/>), which ends every cursor made before it.
/// </summary>
public sealed record DirectoryFeedScope(string ClientId, bool Everyone, IReadOnlyList<string> AllowedGroups, IReadOnlyList<string> GroupFilter)
{
    /// <summary>The scope of <paramref name="client"/>, as its sign-in reads those settings.</summary>
    public static DirectoryFeedScope For(OidcClient client)
    {
        ArgumentNullException.ThrowIfNull(client);
        return new DirectoryFeedScope(
            client.ClientId,
            client.AllowsEveryone,
            [.. client.AllowedGroups.Select(group => group.Trim()).Where(group => group.Length > 0).Distinct(StringComparer.OrdinalIgnoreCase)],
            [.. client.GroupClaimFilter.Select(group => group.Trim()).Where(group => group.Length > 0).Distinct(StringComparer.OrdinalIgnoreCase)]);
    }

    /// <summary>A short hash of the settings, to tell one arrangement from another.</summary>
    public string Fingerprint =>
        Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(
            $"{Everyone}\n{string.Join('\u001f', AllowedGroups.Select(group => group.ToUpperInvariant()).Order(StringComparer.Ordinal))}\n" +
            $"{string.Join('\u001f', GroupFilter.Select(group => group.ToUpperInvariant()).Order(StringComparer.Ordinal))}")))[..16];
}
