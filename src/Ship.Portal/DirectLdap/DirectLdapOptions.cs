using Ship.Ldap;
using Ship.Ldap.Client;

namespace Ship.Portal.DirectLdap;

/// <summary>Where direct LDAP mode keeps its files: the policy in the config folder, the secrets in its key folder.</summary>
internal sealed record DirectLdapOptions(string DataPath, string KeysPath)
{
    /// <summary>Where the service account's password is read from: the file <see cref="BindPasswordFile.EnvironmentVariable"/> names.</summary>
    public BindPasswordFile PasswordFile { get; init; } = BindPasswordFile.FromEnvironment();

    /// <summary>Makes the connection to the directory server; null for the real one (tests put a fake server here).</summary>
    public Func<LdapConnectionSettings, BindPasswordFile, ILdapConnector>? Connector { get; init; }
}
