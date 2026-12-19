namespace Ship.Broker.Core.Setup;

/// <summary>Whether the caller is a domain administrator, as <see cref="ISetupDirectory.CheckCallerAsync"/> found.</summary>
public enum SetupAdministrator
{
    /// <summary>This directory can't tell (direct LDAP mode has no token to read).</summary>
    NotSupported,

    /// <summary>Their token doesn't hold BUILTIN\Administrators (or holds it for deny only).</summary>
    No,

    /// <summary>Their token holds BUILTIN\Administrators.</summary>
    Yes,
}
