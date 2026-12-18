namespace Ship.Ldap;

/// <summary>What a connection test from the setup page found. <see cref="Problem"/> is plain text for the admin.</summary>
public sealed record LdapConnectionTestResult(bool Succeeded, string? Problem)
{
    public static LdapConnectionTestResult Ok { get; } = new(true, null);

    public static LdapConnectionTestResult Failed(string problem) => new(false, problem);
}
