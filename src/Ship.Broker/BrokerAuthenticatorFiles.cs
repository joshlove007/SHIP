using System.Security.Principal;
using System.Text;
using Ship.Broker.Core;
using Ship.Broker.Core.Authenticator;

namespace Ship.Broker;

/// <summary>
/// Authenticators in files on this DC (<see cref="AuthenticatorStorage.BrokerFiles"/>): <c>authenticators\&lt;SID&gt;.bin</c> in
/// the broker's data folder, one per user, each encrypted with DPAPI for this machine (<see cref="ProtectedFile"/>) around a
/// value whose secret is encrypted again with the broker's authenticator key. Nothing goes into Active Directory; but the
/// files aren't replicated or backed up with AD.
/// </summary>
internal sealed class BrokerAuthenticatorFiles : IAuthenticatorStore
{
    public static string DefaultPath { get; } = Path.Combine(BrokerDataDirectory.Path, "authenticators");

    private static readonly byte[] Entropy = System.Text.Encoding.UTF8.GetBytes(Ship.Broker.Core.Backup.DpapiBackupFolder.AuthenticatorsEntropy);

    public AuthenticatorStorage Storage => AuthenticatorStorage.BrokerFiles;

    public Task<string?> ReadAsync(DirectoryAccount account, CancellationToken cancellationToken) =>
        Task.Run(() => ProtectedFile.Load(FileFor(account), Entropy) is { } bytes ? Encoding.UTF8.GetString(bytes) : null, cancellationToken);

    public Task<AuthenticatorWriteOutcome> WriteAsync(DirectoryAccount account, string? value, DirectoryAccount actingAs, CancellationToken cancellationToken) =>
        Task.Run(() =>
        {
            var path = FileFor(account);
            if (value is null)
            {
                // Nothing to remove (even the folder may be gone, after it was lost) is a finished reset too.
                if (File.Exists(path))
                {
                    File.Delete(path);
                }
            }
            else
            {
                // Inherits the data folder's permissions (SYSTEM and Administrators only), which BrokerDataDirectory checks.
                Directory.CreateDirectory(DefaultPath);
                var bytes = Encoding.UTF8.GetBytes(value);
                ProtectedFile.Save(path, bytes, Entropy);
                Array.Clear(bytes);
            }

            return AuthenticatorWriteOutcome.Written;
        }, cancellationToken);

    // The SID is parsed and printed again, so only digits and dashes ever reach the file name.
    private static string FileFor(DirectoryAccount account) => Path.Combine(DefaultPath, new SecurityIdentifier(account.Sid).Value + ".bin");
}
