using System.Text.Json.Nodes;

namespace Ship.Broker.Core.Settings;

/// <summary>
/// A change the broker itself makes to what policy.json already has, when it starts: for a new setting that should be on where
/// an admin already approved what it covers, or a value the broker picks. It runs on every start, so it must change nothing
/// once it has run.
/// </summary>
public interface ISettingsUpgrade
{
    /// <summary>The section's name.</summary>
    string Section { get; }

    /// <summary>Whether it also runs after the broker accepts a hand edit of policy.json.</summary>
    bool AfterEdits => false;

    /// <summary>Changes <paramref name="section"/> (as written in policy.json) in place.</summary>
    /// <returns>Null when nothing changed; otherwise what records the change, once it's saved.</returns>
    Action? Upgrade(JsonObject section);
}
