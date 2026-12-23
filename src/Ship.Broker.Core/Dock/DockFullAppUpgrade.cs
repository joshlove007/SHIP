using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.Extensions.Logging;
using Ship.Broker.Core.Settings;

namespace Ship.Broker.Core.Dock;

/// <summary>
/// Portals paired before <see cref="DockHost.FullApp"/> existed: where an admin approved both the admin console and the account
/// and password pages (on SHIP's pairing page, which records who, or in Settings, Docking), it's turned on, once, and recorded
/// (event 8010). Every other pairing made on SHIP's page gets it written as off, so a later change never turns it on by itself.
/// Entries the pairing page didn't make are left alone, and so are off. Any portal where everything works without a security
/// phrase gets one (<see cref="DockSecurityPhrase"/>).
/// </summary>
internal sealed partial class DockFullAppUpgrade(ILogger<DockFullAppUpgrade> logger) : ISettingsUpgrade
{
    public string Section => DockPolicy.SectionName;

    public Action? Upgrade(JsonObject section)
    {
        ArgumentNullException.ThrowIfNull(section);
        if (Field(section, nameof(DockPolicy.Hosts)) is not JsonArray hosts)
        {
            return null;
        }

        var changed = false;
        var turnedOn = new List<(string Origin, string Admin)>();
        foreach (var host in hosts.OfType<JsonObject>())
        {
            if (PolicyJson.FindKey(host, nameof(DockHost.FullApp)) is null &&
                Text(host, nameof(DockHost.PairedBy)) is { Length: > 0 } admin && Text(host, nameof(DockHost.Origin)) is { Length: > 0 } origin)
            {
                var both = IsTrue(host, nameof(DockHost.AllowConsole)) && IsTrue(host, nameof(DockHost.AccountPages));
                host[nameof(DockHost.FullApp)] = both;
                changed = true;
                if (both)
                {
                    turnedOn.Add((origin, admin));
                }
            }

            // A portal where everything works always has its security phrase.
            if (IsTrue(host, nameof(DockHost.FullApp)) && string.IsNullOrWhiteSpace(Text(host, nameof(DockHost.SecurityPhrase))))
            {
                host[PolicyJson.FindKey(host, nameof(DockHost.SecurityPhrase)) ?? nameof(DockHost.SecurityPhrase)] = DockSecurityPhrase.New();
                changed = true;
            }
        }

        return !changed ? null : () =>
        {
            foreach (var (origin, admin) in turnedOn)
            {
                LogTurnedOn(logger, origin, admin);
            }
        };
    }

    private static JsonNode? Field(JsonObject obj, string name) => PolicyJson.FindKey(obj, name) is { } key ? obj[key] : null;

    private static bool IsTrue(JsonObject obj, string name) => Field(obj, name)?.GetValueKind() == JsonValueKind.True;

    private static string? Text(JsonObject obj, string name) => Field(obj, name) is JsonValue value && value.TryGetValue<string>(out var text) ? text : null;

    [LoggerMessage(EventId = 8010, Level = LogLevel.Information, Message = "Everything SHIP does now works inside the Dock host {Origin}: {Admin} paired it, and it was allowed the admin console and the account and password pages. Turn it off in Settings, Docking (\"Everything works inside the portal\").")]
    private static partial void LogTurnedOn(ILogger logger, string origin, string admin);
}
