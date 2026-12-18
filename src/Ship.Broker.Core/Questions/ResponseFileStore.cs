using System.Text;
using System.Text.RegularExpressions;

namespace Ship.Broker.Core.Questions;

/// <summary>
/// Security answers in files (<see cref="ResponseStorage.BrokerFiles"/>): <c>&lt;SID&gt;.bin</c> in one folder, one per user.
/// How the content is protected is the host's: on a DC, DPAPI and a file only SYSTEM and Administrators can open.
/// </summary>
/// <param name="load">Reads and decrypts a file, or null when there is none.</param>
/// <param name="save">Encrypts and writes a file, replacing it in one step. The folder exists by then.</param>
public partial class ResponseFileStore(string directory, Func<string, byte[]?> load, Action<string, byte[]> save) : IResponseStore
{
    public ResponseStorage Storage => ResponseStorage.BrokerFiles;

    public Task<string?> ReadAsync(DirectoryAccount account, CancellationToken cancellationToken) =>
        Task.Run(() => load(FileFor(account)) is { } bytes ? Encoding.UTF8.GetString(bytes) : null, cancellationToken);

    public Task<ResponseWriteOutcome> WriteAsync(DirectoryAccount account, string? value, DirectoryAccount actingAs, CancellationToken cancellationToken) =>
        Task.Run(() =>
        {
            var path = FileFor(account);
            if (value is null)
            {
                // Nothing saved yet (not even the folder) means there is nothing to clear.
                if (File.Exists(path))
                {
                    File.Delete(path);
                }
            }
            else
            {
                Directory.CreateDirectory(directory);
                save(path, Encoding.UTF8.GetBytes(value));
            }

            return ResponseWriteOutcome.Written;
        }, cancellationToken);

    // Only a well-formed SID (digits and dashes) ever reaches the file name.
    private string FileFor(DirectoryAccount account)
    {
        ArgumentNullException.ThrowIfNull(account);
        return Sid().IsMatch(account.Sid)
            ? Path.Combine(directory, account.Sid.ToUpperInvariant() + ".bin")
            : throw new ArgumentException("The account's SID isn't a SID.", nameof(account));
    }

    [GeneratedRegex(@"\AS-1-[0-9]{1,14}(-[0-9]{1,10}){1,15}\z", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex Sid();
}