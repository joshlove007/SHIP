using System.Buffers.Text;
using System.Text.Json;

namespace Ship.Channel;

/// <summary>
/// Everything a broker needs to enroll with a portal, packed into one string for the installer command:
/// where to connect, which certificate to expect, and the one-time code that proves the admin allowed it.
/// </summary>
public sealed record EnrollmentToken(Uri ChannelUrl, string PortalFingerprint, string Code)
{
    private const string Prefix = "SHIP1.";

    public string Encode()
    {
        var json = JsonSerializer.SerializeToUtf8Bytes(new Wire(ChannelUrl.AbsoluteUri, PortalFingerprint, Code), ChannelProtocol.JsonOptions);
        return Prefix + Base64Url.EncodeToString(json);
    }

    public static EnrollmentToken Decode(string token)
    {
        if (string.IsNullOrWhiteSpace(token) || !token.Trim().StartsWith(Prefix, StringComparison.Ordinal))
        {
            throw new FormatException("This isn't a SHIP enrollment token. Copy the whole command from the SHIP setup page.");
        }

        Wire? wire;
        try
        {
            wire = JsonSerializer.Deserialize<Wire>(Base64Url.DecodeFromChars(token.Trim().AsSpan(Prefix.Length)), ChannelProtocol.JsonOptions);
        }
        catch (Exception ex) when (ex is FormatException or JsonException)
        {
            throw new FormatException("The enrollment token is damaged. Copy the whole command from the SHIP setup page.", ex);
        }

        if (wire is null || !Uri.TryCreate(wire.Url, UriKind.Absolute, out var url) || url.Scheme != "wss")
        {
            throw new FormatException("The enrollment token has no valid wss:// address.");
        }

        var fingerprint = CertificateFingerprint.Normalize(wire.Fingerprint)
                          ?? throw new FormatException("The enrollment token has no valid certificate fingerprint.");
        if (string.IsNullOrWhiteSpace(wire.Code))
        {
            throw new FormatException("The enrollment token has no code.");
        }

        return new EnrollmentToken(url, fingerprint, wire.Code);
    }

    private sealed record Wire(string Url, string Fingerprint, string Code);
}
