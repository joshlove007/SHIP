namespace Ship.Broker.Core.Sessions;

/// <summary>
/// The <c>Sessions</c> section of the broker policy (<c>policy.json</c> on the DC): how session tickets are kept. Read when
/// the broker starts (in direct LDAP mode, when it's turned on), so a change applies at the next start. Not shown in Settings.
/// </summary>
/// <example>
/// <code>
/// "Sessions": {
///   "PersistentKey": true
/// }
/// </code>
/// </example>
public sealed class SessionsPolicy
{
    public const string SectionName = "Sessions";

    /// <summary>
    /// Keep the key session tickets are signed with in a file (<c>ticket-key.bin</c>), so restarting or upgrading the broker
    /// doesn't sign everyone out. False keeps it in memory only, and removes the file. Default: true.
    /// </summary>
    public bool PersistentKey { get; set; } = true;
}
