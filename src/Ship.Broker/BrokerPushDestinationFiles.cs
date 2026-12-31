using Ship.Broker.Core.PushChannels;

namespace Ship.Broker;

/// <summary>
/// Push destinations in files on this DC (<see cref="PushDestinationStorage.BrokerFiles"/>): <c>push\&lt;SID&gt;.bin</c> in the
/// broker's data folder, one per user, each encrypted like the mail password (<see cref="ProtectedFile"/>) around a value the
/// broker sealed to the account. The folder inherits the data folder's permissions (SYSTEM and Administrators only).
/// </summary>
internal sealed class BrokerPushDestinationFiles()
    : PushDestinationFileStore(DefaultPath, path => ProtectedFile.Load(path, Entropy), (path, bytes) => ProtectedFile.Save(path, bytes, Entropy))
{
    private static readonly byte[] Entropy = System.Text.Encoding.UTF8.GetBytes(Ship.Broker.Core.Backup.DpapiBackupFolder.PushDestinationsEntropy);

    public static string DefaultPath { get; } = Path.Combine(BrokerDataDirectory.Path, "push");
}
