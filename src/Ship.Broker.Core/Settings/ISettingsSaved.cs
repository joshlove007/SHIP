namespace Ship.Broker.Core.Settings;

/// <summary>
/// Told about each change Settings saved to a section (a save or a reset, once policy.json was written), with the admin and
/// the section before and after, so a feature can write its own audit events (for example "app added"). Event 8001 is
/// written for every save anyway. Hand edits of policy.json aren't reported here (event 8004).
/// </summary>
public interface ISettingsSaved
{
    /// <summary>The policy section, for example <c>OidcClients</c>.</summary>
    string Section { get; }

    /// <summary>Called after the change applied. Must not throw: the change is already saved.</summary>
    void Saved(SettingsChange change);
}
