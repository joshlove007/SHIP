namespace Ship.Broker.Core.Settings;

/// <summary>Whether policy.json names an admin group, as <see cref="SettingsService.AdminGroupState"/> reads it.</summary>
public enum AdminGroupInPolicy
{
    /// <summary>No <c>Admin:Group</c> at all (or no policy.json).</summary>
    None,

    /// <summary><c>Admin:Group</c> is written, whatever its value.</summary>
    Written,

    /// <summary>policy.json, or its Admin section, can't be read as it is, so it can't be told.</summary>
    Unknown,
}
