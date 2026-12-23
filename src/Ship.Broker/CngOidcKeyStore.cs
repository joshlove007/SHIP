using System.Security.Cryptography;
using System.Text;
using Ship.Broker.Core;
using Ship.Broker.Core.Oidc;

namespace Ship.Broker;

/// <summary>
/// The OpenID Connect signing keys on a DC: RSA-3072 keys in the machine key store, created non-exportable like the channel
/// key (<see cref="BrokerIdentity"/>), so the service (LocalSystem) and administrators can sign with them but nobody can
/// copy them off the DC. There's no backup on purpose: a rebuilt DC makes a new key, and apps pin it again. Which key is
/// current, announced or retiring is in <c>oidc-keys.json</c> in the data folder (public information, owned like the policy
/// file).
/// </summary>
internal sealed class CngOidcKeyStore(string statePath) : IOidcKeyStore
{
    private const string NamePrefix = "SHIP OIDC signing ";
    private const int KeySize = 3072;

    private static readonly CngProvider Provider = CngProvider.MicrosoftSoftwareKeyStorageProvider;

    public static string DefaultStatePath { get; } = Path.Combine(BrokerDataDirectory.Path, "oidc-keys.json");

    public bool IsAvailable => true;

    public string Location => $"in the machine key store of {Environment.MachineName}";

    public string StateLocation => statePath;

    // Only a file that isn't there is "no state yet"; one that can't be read throws, so it's never replaced.
    public string? ReadState()
    {
        try
        {
            return File.ReadAllText(statePath);
        }
        catch (FileNotFoundException)
        {
            return null;
        }
    }

    // The staging file gets its permissions before it takes the state file's place, so a failure there leaves the old state as it was.
    public void WriteState(string text) => StagedFile.Write(statePath, Encoding.UTF8.GetBytes(text), CreateProtected);

    public string CreateKey()
    {
        var name = $"{NamePrefix}{Guid.NewGuid():N}";
        using var key = CngKey.Create(CngAlgorithm.Rsa, name, new CngKeyCreationParameters
        {
            ExportPolicy = CngExportPolicies.None,
            KeyCreationOptions = CngKeyCreationOptions.MachineKey,
            KeyUsage = CngKeyUsages.Signing,
            Provider = Provider,
            Parameters = { new CngProperty("Length", BitConverter.GetBytes(KeySize), CngPropertyOptions.None) },
        });
        return name;
    }

    public RSA? OpenKey(string name)
    {
        // A name this class never makes means a damaged list, which must never read as "the key is gone".
        if (!IsOurs(name))
        {
            throw new CryptographicException($"'{name}' isn't the name of a SHIP signing key.");
        }

        if (!CngKey.Exists(name, Provider, CngKeyOpenOptions.MachineKey))
        {
            return null;
        }

        using var key = CngKey.Open(name, Provider, CngKeyOpenOptions.MachineKey);
        return new RSACng(key);
    }

    public void DeleteKey(string name)
    {
        if (IsOurs(name) && CngKey.Exists(name, Provider, CngKeyOpenOptions.MachineKey))
        {
            using var key = CngKey.Open(name, Provider, CngKeyOpenOptions.MachineKey);
            key.Delete();
        }
    }

    // The state file names keys; only ever ones this class made, never another program's key in the same store.
    private static bool IsOurs(string name) =>
        name.StartsWith(NamePrefix, StringComparison.Ordinal) && Guid.TryParseExact(name.AsSpan(NamePrefix.Length), "N", out _);

    private static FileStream CreateProtected(string staging)
    {
        using (new FileStream(staging, FileMode.CreateNew, FileAccess.Write, FileShare.None))
        {
        }

        BrokerDataDirectory.Protect(staging);
        return new FileStream(staging, FileMode.Open, FileAccess.Write, FileShare.None);
    }
}
