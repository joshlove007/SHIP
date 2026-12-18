namespace Ship.Broker.Core.Settings;

/// <summary>
/// Where the host keeps a write-only setting (a <see cref="SettingEditor.Secret"/> property), such as the SMTP password in
/// a DPAPI file. The value goes in and never comes back out: the Settings area only learns whether one is set.
/// </summary>
public interface ISettingSecret
{
    /// <summary>The policy section, for example <c>Mail</c>.</summary>
    string Section { get; }

    /// <summary>The secret property of the section's policy class, for example <c>Password</c>.</summary>
    string Setting { get; }

    bool IsSet { get; }

    void Save(string value);

    void Clear();
}
