using System.Security.Cryptography;
using Ship.Broker.Core.Oidc;

namespace Ship.Broker.Linux.Storage;

/// <summary>
/// The OpenID Connect signing keys on a Linux broker: RSA-3072 keys, one file each in <c>oidc/</c> in the data folder (mode 0600,
/// sealed with <see cref="SecretSealer"/>), plus <c>oidc-keys.json</c> saying which key is current, announced or retiring. The
/// Windows broker keeps its keys non-exportable in the machine key store, so they can't be copied off the DC; Linux has no such
/// store, so the private half does live in a file the broker can read. That makes the data folder (and any backup of it) as
/// sensitive as the key itself. There's no backup on purpose beyond that: a rebuilt broker makes a new key, and apps pin it again.
/// </summary>
internal sealed class FileOidcKeyStore(BrokerFolder folder, SecretSealer sealer) : IOidcKeyStore
{
    private const string NamePrefix = "SHIP OIDC signing ";
    private const string Purpose = "OIDC signing key";
    private const int KeySize = 3072;

    private string KeyFolder => folder.In("oidc");

    private string StatePath => folder.In("oidc-keys.json");

    public bool IsAvailable => true;

    public string Location => $"in {KeyFolder}";

    public string StateLocation => StatePath;

    // Only a file that isn't there is "no state yet"; one that can't be read throws, so it's never replaced.
    public string? ReadState()
    {
        try
        {
            return File.ReadAllText(StatePath);
        }
        catch (FileNotFoundException)
        {
            return null;
        }
        catch (DirectoryNotFoundException)
        {
            return null;
        }
    }

    public void WriteState(string text) => PrivateFiles.Replace(StatePath, text);

    public string CreateKey()
    {
        using var rsa = RSA.Create(KeySize);
        var name = $"{NamePrefix}{Guid.NewGuid():N}";
        var pkcs8 = rsa.ExportPkcs8PrivateKey();
        try
        {
            PrivateFiles.CreateFolder(KeyFolder);
            PrivateFiles.Replace(PathOf(name), sealer.Seal(pkcs8, Purpose));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(pkcs8);
        }

        return name;
    }

    public RSA? OpenKey(string name)
    {
        // A name this class never makes means a damaged list, which must never read as "the key is gone".
        var path = PathOf(name);
        byte[] sealedKey;
        try
        {
            // Not File.Exists, which also says no when the file can't be looked at: a key that can't be read must throw, never
            // count as gone (it would be dropped and replaced).
            sealedKey = File.ReadAllBytes(path);
        }
        catch (FileNotFoundException)
        {
            return null;
        }
        catch (DirectoryNotFoundException)
        {
            return null;
        }

        var pkcs8 = sealer.Open(sealedKey, Purpose);
        try
        {
            var rsa = RSA.Create();
            try
            {
                rsa.ImportPkcs8PrivateKey(pkcs8, out _);
                return rsa;
            }
            catch
            {
                rsa.Dispose();
                throw;
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(pkcs8);
        }
    }

    public void DeleteKey(string name)
    {
        var path = PathOf(name);
        if (File.Exists(path))
        {
            File.Delete(path);
        }
    }

    // The state file names keys; only ever ones this class made, so a name can't reach any other file.
    private string PathOf(string name) => IsOurs(name)
        ? Path.Combine(KeyFolder, name.Replace(' ', '-') + ".key")
        : throw new CryptographicException($"'{name}' isn't the name of a SHIP signing key.");

    private static bool IsOurs(string name) =>
        name.StartsWith(NamePrefix, StringComparison.Ordinal) && Guid.TryParseExact(name.AsSpan(NamePrefix.Length), "N", out _);
}
