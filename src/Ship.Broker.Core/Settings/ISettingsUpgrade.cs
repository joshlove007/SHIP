using System.Text.Json.Nodes;

namespace Ship.Broker.Core.Settings;

/// <summary>
/// A one-time change to what policy.json already has, made when the broker starts: for a new setting that should be on where
/// an admin already approved what it covers. It runs on every start, so it must change nothing once it has run.
/// </summary>
public interface ISettingsUpgrade
{
    /// <summary>The section's name.</summary>
    string Section { get; }

    /// <summary>Changes <paramref name="section"/> (as written in policy.json) in place.</summary>
    /// <returns>Null when nothing changed; otherwise what records the change, once it's saved.</returns>
    Action? Upgrade(JsonObject section);
}
