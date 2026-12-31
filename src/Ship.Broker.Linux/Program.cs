using System.Reflection;

namespace Ship.Broker.Linux;

/// <summary>The command line of <c>ship-broker</c> (not named Program, so tests that see both this and the portal's Program don't clash).</summary>
internal static class BrokerCommandLine
{
    public static async Task<int> Main(string[] args)
    {
        switch (args)
        {
            case ["version" or "--version"]:
                Console.WriteLine(typeof(BrokerFolder).Assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion ?? "unknown");
                return 0;
            case ["check"]:
                return await CheckCommand.RunAsync(Console.Out, Console.Error, CancellationToken.None);
            case [] or ["help" or "--help" or "-h"]:
                return Usage(0);
            default:
                return Usage(1);
        }
    }

    private static int Usage(int exitCode)
    {
        var write = exitCode == 0 ? Console.Out : Console.Error;
        write.WriteLine("ship-broker (Linux): the SHIP broker for Samba AD, Active Directory and other LDAP servers.");
        write.WriteLine("Usage:");
        write.WriteLine("  ship-broker check     Try the directory connection and say what is wrong, if anything");
        write.WriteLine("  ship-broker version");
        write.WriteLine($"Files live in the folder named by {BrokerFolder.EnvironmentVariable} ({BrokerFolder.DefaultPath} by default).");
        write.WriteLine($"The directory is set in {BrokerFolder.DefaultPath}/ldap.json or Ship__Ldap__* variables; its password is read from the file named by {Ship.Ldap.BindPasswordFile.EnvironmentVariable}.");
        return exitCode;
    }
}
