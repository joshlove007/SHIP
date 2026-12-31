using Ship.Broker.Core.Backup;

namespace Ship.Broker;

/// <summary><c>ship-broker restore</c> on the domain controller (<see cref="BackupRestore"/>), in an elevated prompt with the service stopped.</summary>
internal static class RestoreCommand
{
    public static int Run(string backupPath, string keyPath, bool confirmed)
    {
        // Checked before the folder is: a file someone moved in with their own permissions makes it discard everything.
        var folder = new WindowsBackupFolder();
        if (Inside(keyPath, BrokerDataDirectory.Path) || (Inside(backupPath, BrokerDataDirectory.Path) && !Inside(backupPath, folder.DefaultFolder)))
        {
            Console.Error.WriteLine($"Keep the private key (and a backup copied from elsewhere) outside {BrokerDataDirectory.Path}, then run restore again.");
            return 1;
        }

        try
        {
            if (BrokerDataDirectory.Ensure())
            {
                Console.Error.WriteLine($"{BrokerDataDirectory.Path} could be changed by other users, so its old contents were discarded.");
            }
        }
        catch (Exception ex) when (ex is InvalidOperationException or IOException or UnauthorizedAccessException)
        {
            Console.Error.WriteLine($"{ex.Message} Run this in an elevated prompt.");
            return 2;
        }

        return BackupRestore.Run(
            folder, backupPath, keyPath, Console.Out, Console.Error, confirmed ? null : Console.ReadLine, BackupRestore.ReadPassphrase);
    }

    private static bool Inside(string path, string folder) =>
        Path.GetFullPath(path).StartsWith(folder + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase);
}
