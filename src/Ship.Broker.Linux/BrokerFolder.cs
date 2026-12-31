namespace Ship.Broker.Linux;

/// <summary>
/// The broker's data folder: the portal address and certificate pin (<c>broker.json</c>), the channel identity, the policy
/// (<c>policy.json</c>), the LDAP connection (<c>ldap.json</c>) and every secret the broker keeps. On Windows the service's folder is
/// locked down with ACLs; here it is a folder only the broker's own user can open (mode 0700), usually a Docker volume
/// mounted at <c>/data</c>. Nothing in it is trusted if anyone else could have written to it, so a folder that isn't ours is
/// refused rather than used.
/// </summary>
internal sealed class BrokerFolder(string path)
{
    /// <summary>Names the data folder, for a service that keeps it elsewhere than <see cref="DefaultPath"/>.</summary>
    public const string EnvironmentVariable = "SHIP_BROKER_DATA";

    /// <summary>Names the policy file when it should live outside the data folder (for example a read-only mount).</summary>
    public const string PolicyEnvironmentVariable = "SHIP_BROKER_POLICY";

    public const string DefaultPath = "/data";

    public string Path { get; } = System.IO.Path.GetFullPath(path);

    public static BrokerFolder FromEnvironment() =>
        new(Environment.GetEnvironmentVariable(EnvironmentVariable) is { Length: > 0 } path ? path : DefaultPath);

    /// <summary>A file or folder in the data folder, by name.</summary>
    public string In(string name) => System.IO.Path.Combine(Path, name);

    /// <summary><c>policy.json</c>: in the data folder unless <see cref="PolicyEnvironmentVariable"/> names another place.</summary>
    public string PolicyPath =>
        Environment.GetEnvironmentVariable(PolicyEnvironmentVariable) is { Length: > 0 } policy ? System.IO.Path.GetFullPath(policy) : In("policy.json");

    public string BrokerSettingsPath => In("broker.json");

    public string LdapSettingsPath => In("ldap.json");

    /// <summary>
    /// Makes the folder if it's missing, and makes sure only this user can use it. A folder that other users could read or
    /// change is tightened to mode 0700 when it's ours to change.
    /// </summary>
    /// <exception cref="InvalidOperationException">The folder is a link, or belongs to someone else.</exception>
    public void Ensure()
    {
        var directory = new DirectoryInfo(Path);
        if (!directory.Exists)
        {
            PrivateFiles.CreateFolder(Path);
            return;
        }

        if (directory.LinkTarget is not null || directory.Attributes.HasFlag(FileAttributes.ReparsePoint))
        {
            throw new InvalidOperationException($"{Path} is a link to another location. Delete it, or point {EnvironmentVariable} at the real folder.");
        }

        if (OperatingSystem.IsWindows())
        {
            return;
        }

        const UnixFileMode Private = UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute;
        if (File.GetUnixFileMode(Path) != Private)
        {
            try
            {
                File.SetUnixFileMode(Path, Private);
            }
            catch (UnauthorizedAccessException)
            {
                throw new InvalidOperationException($"{Path} isn't owned by the user the broker runs as, so it can't be trusted. Make that user the owner (chown) and run the broker again.");
            }
        }
    }
}
