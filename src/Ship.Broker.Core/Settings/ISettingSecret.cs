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

    /// <summary>Stores <paramref name="value"/>. Called before the section is written, with the section's new values.</summary>
    /// <param name="policy">The section's policy object as it's about to be saved, for secrets tied to other settings (the SMTP
    /// password is tied to the server it's for).</param>
    void Save(string value, object policy);

    void Clear();

    /// <summary>Why <paramref name="value"/> can't be this secret (a token of the wrong shape), or null. Never repeats the value.</summary>
    string? Problem(string value) => null;
}
