using Ship.Broker.Core.Questions;

namespace Ship.Broker;

/// <summary>
/// Security answers in files on this DC (<see cref="ResponseStorage.BrokerFiles"/>): <c>responses\&lt;SID&gt;.bin</c> in the
/// broker's data folder, one per user, each encrypted like the mail password (<see cref="ProtectedFile"/>). Nothing goes
/// into Active Directory, so other users and other DCs never see them; but they aren't replicated or backed up with AD.
/// The folder inherits the data folder's permissions (SYSTEM and Administrators only), which BrokerDataDirectory checks.
/// </summary>
internal sealed class BrokerResponseFiles()
    : ResponseFileStore(DefaultPath, path => ProtectedFile.Load(path, Entropy), (path, bytes) => ProtectedFile.Save(path, bytes, Entropy))
{
    private static readonly byte[] Entropy = System.Text.Encoding.UTF8.GetBytes(Ship.Broker.Core.Backup.DpapiBackupFolder.ResponsesEntropy);

    public static string DefaultPath { get; } = Path.Combine(BrokerDataDirectory.Path, "responses");
}