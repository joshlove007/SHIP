namespace Ship.Broker.Linux;

/// <summary>The command line of <c>ship-broker</c> (not named Program, so tests that see both this and the portal's Program don't clash).</summary>
internal static class BrokerCommandLine
{
    public static async Task<int> Main(string[] args)
    {
        switch (args)
        {
            case ["enroll", var token]:
                return await Pairing.EnrollCommand.RunAsync(token, BrokerFolder.FromEnvironment(), Console.Out, Console.Error, CancellationToken.None);
            case ["check"]:
                return await CheckCommand.RunAsync(Console.Out, Console.Error, CancellationToken.None);
            case ["sessions", "rotate-key"]:
                return await SessionsCommand.RotateKeyAsync(BrokerFolder.FromEnvironment(), Console.Out, Console.Error);
            case ["restore", var backup, var key, .. var rest] when rest is [] or ["--yes"]:
                return RestoreCommand.Run(
                    BrokerFolder.FromEnvironment(), backup, key, Console.Out, Console.Error, rest is [] ? Console.ReadLine : null, Ship.Broker.Core.Backup.BackupRestore.ReadPassphrase);
            case ["activity", "verify"]:
                return ActivityCommand.Verify(BrokerFolder.FromEnvironment(), Console.Out, Console.Error);
            case ["version" or "--version"]:
                Console.WriteLine(Pairing.BrokerInfo.Version);
                return 0;
            case [] or ["run"]:
                return await BrokerHost.RunAsync(args, CancellationToken.None);
            case ["help" or "--help" or "-h"]:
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
        write.WriteLine("  ship-broker enroll <token>        Pair with a SHIP portal (copy the token from its setup page)");
        write.WriteLine("  ship-broker check                 Try the directory connection and say what is wrong, if anything");
        write.WriteLine("  ship-broker sessions rotate-key   Make a new session key; sessions signed before keep working until they expire");
        write.WriteLine("                                    (running it twice signs everyone out)");
        write.WriteLine("  ship-broker restore <backup> <private key> [--yes]");
        write.WriteLine("                                    Put an encrypted backup back (stop the broker first)");
        write.WriteLine("  ship-broker activity verify       Check the activity log's hash chain");
        write.WriteLine("  ship-broker version");
        write.WriteLine("  ship-broker [run]                 Run the broker (the container's or the systemd service's main process)");
        write.WriteLine();
        write.WriteLine($"Files live in the folder named by {BrokerFolder.EnvironmentVariable} ({BrokerFolder.DefaultPath} by default).");
        write.WriteLine($"The directory is set in ldap.json there or in Ship__Ldap__* variables; the service account's password is read from the file named by {Ship.Ldap.BindPasswordFile.EnvironmentVariable}.");
        return exitCode;
    }
}
