using System.Security.Principal;
using System.Text;
using Ship.Broker.Core;
using Ship.Broker.Core.Questions;

namespace Ship.Broker;

/// <summary>
/// Security answers in files on this DC (<see cref="ResponseStorage.BrokerFiles"/>): <c>responses\&lt;SID&gt;.bin</c> in the
/// broker's data folder, one per user, each encrypted like the mail password (<see cref="ProtectedFile"/>). Nothing goes
/// into Active Directory, so other users and other DCs never see them; but they aren't replicated or backed up with AD.
/// </summary>
internal sealed class BrokerResponseFiles : IResponseStore
{
    public static string DefaultPath { get; } = Path.Combine(BrokerDataDirectory.Path, "responses");

    private static readonly byte[] Entropy = "SHIP Broker security answers v1"u8.ToArray();

    public ResponseStorage Storage => ResponseStorage.BrokerFiles;

    public Task<string?> ReadAsync(DirectoryAccount account, CancellationToken cancellationToken) =>
        Task.Run(() => ProtectedFile.Load(FileFor(account), Entropy) is { } bytes ? Encoding.UTF8.GetString(bytes) : null, cancellationToken);

    public Task<ResponseWriteOutcome> WriteAsync(DirectoryAccount account, string? value, DirectoryAccount actingAs, CancellationToken cancellationToken) =>
        Task.Run(() =>
        {
            var path = FileFor(account);
            if (value is null)
            {
                File.Delete(path);
            }
            else
            {
                // Inherits the data folder's permissions (SYSTEM and Administrators only), which BrokerDataDirectory checks.
                Directory.CreateDirectory(DefaultPath);
                ProtectedFile.Save(path, Encoding.UTF8.GetBytes(value), Entropy);
            }

            return ResponseWriteOutcome.Written;
        }, cancellationToken);

    // The SID is parsed and printed again, so only digits and dashes ever reach the file name.
    private static string FileFor(DirectoryAccount account) => Path.Combine(DefaultPath, new SecurityIdentifier(account.Sid).Value + ".bin");
}
