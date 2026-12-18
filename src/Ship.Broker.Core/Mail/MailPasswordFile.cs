using System.Security.Cryptography;
using System.Text;

namespace Ship.Broker.Core.Mail;

/// <summary>
/// The SMTP password and the fingerprint of the server it's for, protected together as one file and replaced in one step:
/// the new content goes to a temporary file with its final permissions, which then replaces the old file. A save that's cut
/// short leaves the old file (old password, old server) as it was. Reads share the file with a replacement in progress,
/// so sending mail can't hold up a save.
/// </summary>
public sealed class MailPasswordFile(string path, IMailPasswordProtection protection) : IMailPasswordStore
{
    // Version 2 content. Version 1 files held just the password, with the server (if any) in a separate .endpoint file;
    // they read as unbound, so the password is held back until it's entered again.
    private static readonly byte[] Marker = "SHIP-MAIL-2\n"u8.ToArray();
    private const int Attempts = 5;

    public bool Exists => File.Exists(path);

    public void Save(string password, string endpoint)
    {
        ArgumentNullException.ThrowIfNull(password);
        ArgumentException.ThrowIfNullOrEmpty(endpoint);
        if (endpoint.Contains('\n', StringComparison.Ordinal))
        {
            throw new ArgumentException("The endpoint can't contain a line break.", nameof(endpoint));
        }

        var plain = Encode(password, endpoint);
        var temp = $"{path}.{Guid.NewGuid():N}.tmp";
        try
        {
            var content = protection.Protect(plain);
            using (var stream = protection.Create(temp))
            {
                stream.Write(content);
            }

            Retry(() => FileReplacement.Replace(temp, path));
            protection.Secure(path);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plain);
            File.Delete(temp);
        }

        File.Delete(LegacyEndpointPath);
    }

    public MailPasswordSnapshot? Load()
    {
        byte[] content;
        try
        {
            content = Retry(() =>
            {
                using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
                using var buffer = new MemoryStream();
                stream.CopyTo(buffer);
                return buffer.ToArray();
            });
        }
        catch (Exception ex) when (ex is FileNotFoundException or DirectoryNotFoundException)
        {
            return null;
        }

        var plain = protection.Unprotect(content);
        try
        {
            return Decode(plain);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plain);
        }
    }

    public void Delete()
    {
        Retry(() => File.Delete(path));
        File.Delete(LegacyEndpointPath);
    }

    private string LegacyEndpointPath => Path.ChangeExtension(path, ".endpoint");

    internal static byte[] Encode(string password, string endpoint) => [.. Marker, .. Encoding.UTF8.GetBytes(endpoint + "\n" + password)];

    internal static MailPasswordSnapshot Decode(byte[] plain)
    {
        if (!plain.AsSpan().StartsWith(Marker))
        {
            return new MailPasswordSnapshot(Encoding.UTF8.GetString(plain), null);
        }

        var rest = plain.AsSpan(Marker.Length);
        var newline = rest.IndexOf((byte)'\n');
        return newline < 0
            ? new MailPasswordSnapshot(Encoding.UTF8.GetString(rest), null)
            : new MailPasswordSnapshot(Encoding.UTF8.GetString(rest[(newline + 1)..]), Encoding.UTF8.GetString(rest[..newline]));
    }

    // Windows briefly refuses to open or replace a file that's being replaced or read; that passes within milliseconds.
    private static void Retry(Action action) => Retry(() =>
    {
        action();
        return true;
    });

    private static T Retry<T>(Func<T> action)
    {
        for (var attempt = 1; ; attempt++)
        {
            try
            {
                return action();
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException && ex is not FileNotFoundException and not DirectoryNotFoundException && attempt < Attempts)
            {
                Thread.Sleep(20 * attempt);
            }
        }
    }
}