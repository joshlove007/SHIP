namespace Ship.Broker.Core.Admin;

/// <summary>
/// The <c>Admin</c> section of the broker policy (<c>policy.json</c> on the DC): who may use the directory admin console,
/// and how careful it is.
/// </summary>
/// <example>
/// <code>
/// "Admin": {
///   "Group": "SHIP Admins",
///   "ProtectedActionMaxSignInAge": "00:15:00",
///   "AllowProtectedAccounts": true
/// }
/// </code>
/// </example>
public sealed class AdminPolicy
{
    public const string SectionName = "Admin";

    /// <summary>
    /// The AD group (sAMAccountName or distinguished name) whose members, directly or through nested groups, may use the
    /// console. Default: none, which switches the console off.
    /// </summary>
    public string? Group { get; set; }

    /// <summary>
    /// Password resets, and any action on a protected account (adminCount=1), need a session that signed in at most this
    /// long ago. Older sessions are sent back through sign-in first. Default: 15 minutes.
    /// </summary>
    public TimeSpan ProtectedActionMaxSignInAge { get; set; } = TimeSpan.FromMinutes(15);

    /// <summary>Lets admins act on protected accounts (adminCount=1) at all. AD's own permissions still apply. Default: on.</summary>
    public bool AllowProtectedAccounts { get; set; } = true;

    public bool ConsoleEnabled => !string.IsNullOrWhiteSpace(Group);
}
