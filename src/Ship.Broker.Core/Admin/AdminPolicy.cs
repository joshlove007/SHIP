namespace Ship.Broker.Core.Admin;

/// <summary>Broker policy section "Admin": who may use the directory admin console and how careful it is.</summary>
public sealed class AdminPolicy
{
    public const string SectionName = "Admin";

    /// <summary>
    /// The AD group (sAMAccountName or distinguished name) whose members, directly or through nested groups, may use the
    /// console. Empty switches the console off.
    /// </summary>
    public string? Group { get; set; }

    /// <summary>
    /// Password resets, and any action on a protected account (adminCount=1), need a session that signed in at most this
    /// long ago. Older sessions are sent back through sign-in first.
    /// </summary>
    public TimeSpan ProtectedActionMaxSignInAge { get; set; } = TimeSpan.FromMinutes(15);

    /// <summary>Whether admins may act on protected accounts (adminCount=1) at all. AD's own permissions still apply.</summary>
    public bool AllowProtectedAccounts { get; set; } = true;

    public bool ConsoleEnabled => !string.IsNullOrWhiteSpace(Group);
}
