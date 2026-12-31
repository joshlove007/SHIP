using System.Reflection;

namespace Ship.Broker.Linux;

/// <summary>The command line of <c>ship-broker</c> (not named Program, so tests that see both this and the portal's Program don't clash).</summary>
internal static class BrokerCommandLine
{
    public static int Main(string[] args) => args switch
    {
        ["version" or "--version"] => Version(),
        [] or ["help" or "--help" or "-h"] => Usage(0),
        _ => Usage(1),
    };

    private static int Version()
    {
        Console.WriteLine(typeof(BrokerFolder).Assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion ?? "unknown");
        return 0;
    }

    private static int Usage(int exitCode)
    {
        var write = exitCode == 0 ? Console.Out : Console.Error;
        write.WriteLine("ship-broker (Linux): the SHIP broker for Samba AD, Active Directory and other LDAP servers.");
        write.WriteLine("Usage:");
        write.WriteLine("  ship-broker version");
        write.WriteLine($"Files live in the folder named by {BrokerFolder.EnvironmentVariable} ({BrokerFolder.DefaultPath} by default).");
        return exitCode;
    }
}
