using System.Buffers.Binary;
using System.Globalization;
using System.Text;
using Ship.Broker.Core;
using Ship.Broker.Core.Admin;

namespace Ship.Tests.Broker;

// LAPS and BitLocker: values on the fake's computers the way Active Directory holds them, and DPAPI-NG decryption that only
// "works" for admins the test lets decrypt (the fake blob is the plaintext itself).
internal sealed partial class FakeDirectory : IAdminSecretsDirectory
{
    /// <summary>Whether Windows would decrypt encrypted LAPS passwords for the admin (an authorized decryptor in the LAPS policy).</summary>
    public bool LapsDecryptionAllowed { get; set; } = true;

    public Task<LapsDecryption> DecryptLapsPasswordAsync(DirectoryAccount admin, byte[] protectedBlob, CancellationToken cancellationToken)
    {
        AdminCalls.Add($"decrypt LAPS by {admin.SamAccountName}");
        return Task.FromResult(LapsDecryptionAllowed ? new LapsDecryption(LapsDecryptOutcome.Done, [.. protectedBlob]) : new LapsDecryption(LapsDecryptOutcome.Refused));
    }

    /// <summary>A Windows LAPS password in clear text (msLAPS-Password) and its expiry.</summary>
    public void SetWindowsLaps(Guid computer, string account, string password, DateTimeOffset updated, DateTimeOffset expires)
    {
        var item = Object(computer);
        item.Values[AdminSecretText.WindowsLapsPassword] = [LapsJson(account, password, updated)];
        item.Values[AdminSecretText.WindowsLapsExpiry] = [expires.ToFileTime().ToString(CultureInfo.InvariantCulture)];
    }

    /// <summary>An encrypted Windows LAPS password (msLAPS-EncryptedPassword, with its header) and its expiry.</summary>
    public void SetEncryptedLaps(Guid computer, string account, string password, DateTimeOffset updated, DateTimeOffset expires, string? json = null)
    {
        var blob = Encoding.Unicode.GetBytes((json ?? LapsJson(account, password, updated)) + "\0");
        var value = new byte[16 + blob.Length];
        var fileTime = updated.ToFileTime();
        BinaryPrimitives.WriteUInt32LittleEndian(value.AsSpan(0, 4), (uint)(fileTime >> 32));
        BinaryPrimitives.WriteUInt32LittleEndian(value.AsSpan(4, 4), (uint)fileTime);
        BinaryPrimitives.WriteUInt32LittleEndian(value.AsSpan(8, 4), (uint)blob.Length);
        blob.CopyTo(value, 16);
        var item = Object(computer);
        item.Values[AdminSecretText.WindowsLapsEncryptedPassword] = [Convert.ToHexString(value)];
        item.Values[AdminSecretText.WindowsLapsExpiry] = [expires.ToFileTime().ToString(CultureInfo.InvariantCulture)];
    }

    /// <summary>A legacy LAPS password (ms-Mcs-AdmPwd) and its expiry.</summary>
    public void SetLegacyLaps(Guid computer, string password, DateTimeOffset expires)
    {
        var item = Object(computer);
        item.Values[AdminSecretText.LegacyLapsPassword] = [password];
        item.Values[AdminSecretText.LegacyLapsExpiry] = [expires.ToFileTime().ToString(CultureInfo.InvariantCulture)];
    }

    /// <summary>A BitLocker recovery key stored under a computer, named the way BitLocker names it; returns the object's objectGUID.</summary>
    public Guid AddBitLockerKey(Guid computer, Guid keyId, DateTimeOffset added, string recoveryPassword)
    {
        var id = Guid.NewGuid();
        var name = added.ToString("yyyy-MM-dd'T'HH:mm:sszzz", CultureInfo.InvariantCulture) + keyId.ToString("B").ToUpperInvariant();
        var item = Make(id, $"CN={name.Replace("+", "\\+", StringComparison.Ordinal)},{Object(computer).DistinguishedName}", ["top", AdminSecretText.RecoveryClass],
            ("showInAdvancedViewOnly", "TRUE"), (AdminSecretText.RecoveryGuid, Convert.ToHexString(keyId.ToByteArray())),
            (AdminSecretText.RecoveryPassword, recoveryPassword));
        _objects.Add(item);
        return id;
    }

    private static string LapsJson(string account, string password, DateTimeOffset updated) =>
        $$"""{"n":"{{account}}","t":"{{updated.ToFileTime():x}}","p":"{{password}}"}""";
}
