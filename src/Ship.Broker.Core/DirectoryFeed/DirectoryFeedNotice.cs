using Microsoft.Extensions.Options;
using Ship.Broker.Core.Oidc;
using Ship.Broker.Core.Settings;
using Ship.Channel;

namespace Ship.Broker.Core.DirectoryFeed;

/// <summary>
/// At the top of Settings, Apps: each app whose directory feed has no answer because a group its settings name doesn't resolve
/// (the app itself is only told <c>group_unresolved</c>, never the name). As of the app's last read.
/// </summary>
public sealed class DirectoryFeedNotice(DirectoryFeed feed, IOptionsMonitor<OidcClientsPolicy> policy) : ISettingsNotice
{
    public string Section => OidcClientsPolicy.SectionName;

    public string? Warning => Rows is { Count: > 0 } rows ? string.Join(' ', rows.Select(row => row.Message)) : null;

    public IReadOnlyList<SettingRowWarning> Rows
    {
        get
        {
            OidcClientsPolicy current;
            try
            {
                current = policy.CurrentValue;
            }
            catch (OptionsValidationException)
            {
                return [];
            }

            return [.. feed.Unresolved([.. current.Clients.Where(client => client is not null)])
                .Select(found => new SettingRowWarning(
                    nameof(OidcClientsPolicy.Clients), nameof(OidcClient.ClientId), found.Client.ClientId,
                    $"The directory feed of {found.Client.Name} has stopped, so disabled and locked accounts aren't reaching it: the group " +
                    $"\u201c{found.Group}\u201d in its settings doesn't resolve to exactly one group (renamed, deleted or never there). " +
                    "Give the group that name again, or correct \u201cWho may sign in\u201d or \u201cGroups the app may see\u201d for the app."))];
        }
    }
}
