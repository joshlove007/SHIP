using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace Ship.Channel;

/// <summary>SHA-256 certificate fingerprints, used to pin the portal and broker certificates to each other.</summary>
public static class CertificateFingerprint
{
    public static string Of(X509Certificate certificate)
    {
        ArgumentNullException.ThrowIfNull(certificate);
        return Convert.ToHexString(SHA256.HashData(certificate.GetRawCertData()));
    }

    /// <summary>Normalizes user input ("AB:CD:..." or "abcd...") to 64 uppercase hex characters, or returns null if it isn't one.</summary>
    public static string? Normalize(string? value)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            return null;
        }

        var hex = value.Replace(":", string.Empty, StringComparison.Ordinal).Replace(" ", string.Empty, StringComparison.Ordinal).ToUpperInvariant();
        return hex.Length == 64 && hex.All(Uri.IsHexDigit) ? hex : null;
    }

    public static bool Matches(X509Certificate? certificate, string expectedFingerprint)
    {
        var expected = Normalize(expectedFingerprint);
        if (certificate is null || expected is null)
        {
            return false;
        }

        return CryptographicOperations.FixedTimeEquals(
            SHA256.HashData(certificate.GetRawCertData()),
            Convert.FromHexString(expected));
    }

    /// <summary>Groups of four for display: <c>AB12 CD34 ...</c>.</summary>
    public static string Format(string fingerprint) =>
        string.Join(' ', fingerprint.Chunk(4).Select(chunk => new string(chunk)));
}
