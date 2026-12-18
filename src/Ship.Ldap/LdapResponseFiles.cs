using Ship.Broker.Core;
using Ship.Broker.Core.Questions;
using Ship.Ldap.Directory;

namespace Ship.Ldap;

/// <summary>
/// Security answers in direct LDAP mode with <see cref="ResponseStorage.BrokerFiles"/>: one file per user,
/// <c>&lt;SID&gt;.bin</c> in <c>responses</c> in the portal's key folder, in a folder and files only the app can open, each
/// encrypted with the portal's data protection keys (as the SMTP password is), around SHIP's peppered answer hashes. Nothing
/// goes into the directory. A user saves their own answers after SHIP checked them; an admin clearing someone else's is
/// limited to DirectLdap:AdminOus, like the console's other changes.
/// </summary>
internal sealed class LdapResponseFiles : IResponseStore
{
    private readonly string _folder;
    private readonly LdapDirectory _directory;
    private readonly ResponseFileStore _files;

    /// <param name="protect">Encrypts a file's content (the portal's data protection).</param>
    /// <param name="unprotect">Decrypts it again.</param>
    public LdapResponseFiles(string folder, LdapDirectory directory, Func<byte[], byte[]> protect, Func<byte[], byte[]> unprotect)
    {
        _folder = folder;
        _directory = directory;
        _files = new ResponseFileStore(
            folder,
            path => File.Exists(path) ? unprotect(File.ReadAllBytes(path)) : null,
            (path, bytes) =>
            {
                var sealedBytes = protect(bytes);
                Array.Clear(bytes);
                PrivateFile.Replace(path, sealedBytes);
            });
    }

    public ResponseStorage Storage => ResponseStorage.BrokerFiles;

    public Task<string?> ReadAsync(DirectoryAccount account, CancellationToken cancellationToken) => _files.ReadAsync(account, cancellationToken);

    public Task<ResponseWriteOutcome> WriteAsync(DirectoryAccount account, string? value, DirectoryAccount actingAs, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(account);
        ArgumentNullException.ThrowIfNull(actingAs);
        if (!string.Equals(account.Sid, actingAs.Sid, StringComparison.OrdinalIgnoreCase) && !_directory.MayAdminChange(actingAs, account, "clear security questions"))
        {
            return Task.FromResult(ResponseWriteOutcome.Denied);
        }

        // Made here first, so the folder is the app's alone from the start.
        if (value is not null)
        {
            PrivateFile.CreateFolder(_folder);
        }

        return _files.WriteAsync(account, value, actingAs, cancellationToken);
    }
}
