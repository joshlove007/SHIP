using System.Text;
using Ship.Broker.Core.Backup;
using Ship.WebAuthn;

namespace Ship.Broker;

/// <summary>
/// Passkeys in files on this DC: <c>passkeys\&lt;objectGUID&gt;.bin</c> in the broker's data folder, each encrypted with
/// DPAPI for this machine (<see cref="ProtectedFile"/>). The folder inherits the data folder's permissions (SYSTEM and
/// Administrators only), which BrokerDataDirectory checks.
/// </summary>
internal static class BrokerPasskeyFiles
{
    private static readonly byte[] Entropy = Encoding.UTF8.GetBytes(DpapiBackupFolder.PasskeysEntropy);

    public static FilePasskeyStore Create(string folder) => new(
        folder,
        path => ProtectedFile.Load(path, Entropy),
        (path, bytes) =>
        {
            Directory.CreateDirectory(folder);
            ProtectedFile.Save(path, bytes, Entropy);
        },
        () => Directory.CreateDirectory(folder));
}
