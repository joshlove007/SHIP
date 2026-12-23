using System.Security.Cryptography;
using Ship.Broker.Core.Oidc;

namespace Ship.Tests.Broker;

/// <summary>
/// The OpenID Connect key store in memory, standing in for the machine key store on a DC. Keys are made exportable here
/// only so the fake can hand out a fresh handle for each open, as CNG does.
/// </summary>
internal sealed class FakeOidcKeyStore : IOidcKeyStore
{
    private readonly Dictionary<string, RSAParameters> _keys = new(StringComparer.Ordinal);
    private int _created;

    public bool IsAvailable => true;

    public string Location => "in the test's key store";

    public string StateLocation => "the test's state";

    public string? State { get; set; }

    /// <summary>Makes reading the state fail, like a file whose permissions were changed.</summary>
    public bool Unreadable { get; set; }

    /// <summary>Makes saving the state fail, like a full disk.</summary>
    public bool FailWrites { get; set; }

    public IReadOnlyCollection<string> Names => _keys.Keys;

    public int Created => _created;

    public string? ReadState() => Unreadable ? throw new UnauthorizedAccessException("Access is denied.") : State;

    public void WriteState(string text) => State = FailWrites ? throw new IOException("There is not enough space on the disk.") : text;

    public string CreateKey()
    {
        using var rsa = RSA.Create(3072);
        var name = $"test key {++_created}";
        _keys[name] = rsa.ExportParameters(includePrivateParameters: true);
        return name;
    }

    public RSA? OpenKey(string name) => _keys.TryGetValue(name, out var parameters) ? RSA.Create(parameters) : null;

    public void DeleteKey(string name) => _keys.Remove(name);
}
