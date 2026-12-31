using Ship.Broker.Core.Backup;
using Ship.Broker.Linux.Storage;

namespace Ship.Broker.Linux;

/// <summary><c>ship-broker restore</c> on Linux (<see cref="BackupRestore"/>).</summary>
internal static class RestoreCommand
{
    public static int Run(BrokerFolder folder, string backupPath, string keyPath, TextWriter output, TextWriter error, Func<string?>? confirm, Func<string?> passphrase)
    {
        try
        {
            folder.Ensure();
        }
        catch (InvalidOperationException ex)
        {
            error.WriteLine($"Nothing was restored: {ex.Message}");
            return 2;
        }

        return BackupRestore.Run(new LinuxBackupSource(folder), backupPath, keyPath, output, error, confirm, passphrase);
    }
}
