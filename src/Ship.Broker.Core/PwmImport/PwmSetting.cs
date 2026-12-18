namespace Ship.Broker.Core.PwmImport;

/// <summary>One <c>&lt;setting&gt;</c> of a PWM configuration.</summary>
/// <param name="Profile">The PWM profile it belongs to (for example <c>default</c>), or null for a setting without profiles.</param>
/// <param name="Values">
/// Its values. Always empty for settings SHIP never reads the value of (passwords, keys, certificates, files, web
/// services and actions), so those never leave this reader.
/// </param>
public sealed record PwmSetting(string Key, string? Profile, string? Syntax, IReadOnlyList<PwmValue> Values)
{
    /// <summary>Kinds of PWM settings that hold secrets (only ever reported by name).</summary>
    public bool IsSecret => Syntax is "PASSWORD" or "PRIVATE_KEY" or "NAMED_SECRET";

    /// <summary>The setting as PWM shows it: its key and, for profile settings, the profile.</summary>
    public string Name => Profile is null ? Key : $"{Key} ({Profile})";
}