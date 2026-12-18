namespace Ship.Broker.Core.Recovery;

/// <summary>
/// The <c>Recovery</c> section of the broker policy (<c>policy.json</c> on the DC): whether users may reset a forgotten
/// password with a code sent to their recovery email, and which users.
/// </summary>
/// <example>
/// <code>
/// "Recovery": {
///   "Enabled": true,
///   "AllowedOus": [ "OU=People,DC=example,DC=com" ],
///   "UnlockOnReset": true,
///   "NotifyOnReset": true
/// }
/// </code>
/// </example>
public sealed class RecoveryPolicy
{
    public const string SectionName = "Recovery";

    /// <summary>Turns password recovery on. It also needs mail. Default: off.</summary>
    public bool Enabled { get; set; }

    /// <summary>
    /// Distinguished names of the OUs whose users may reset a forgotten password, sub-OUs included. Default: empty, which
    /// means the whole domain.
    /// </summary>
    public IReadOnlyList<string> AllowedOus { get; set; } = [];

    /// <summary>Clears a lockout when the password is reset. Default: on.</summary>
    public bool UnlockOnReset { get; set; } = true;

    /// <summary>Emails the recovery address after a reset, so the owner notices a reset they didn't make. Default: on.</summary>
    public bool NotifyOnReset { get; set; } = true;
}
