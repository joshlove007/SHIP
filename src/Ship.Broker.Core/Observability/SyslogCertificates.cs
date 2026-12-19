using System.Net.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace Ship.Broker.Core.Observability;

/// <summary>Checking a TLS syslog server: against a CA an admin pasted, a public key pin, or the machine's trusted roots.</summary>
public static class SyslogCertificates
{
    private static readonly Oid ServerAuthentication = new("1.3.6.1.5.5.7.3.1");

    /// <summary>The certificates in a PEM text, or null when it holds none or anything else that isn't one.</summary>
    public static X509Certificate2Collection? ParseAuthorities(string? pem)
    {
        if (string.IsNullOrWhiteSpace(pem) || pem.Length > AuditForwardingPolicy.MaxCertificateLength ||
            !pem.Contains("-----BEGIN CERTIFICATE-----", StringComparison.Ordinal))
        {
            return null;
        }

        var collection = new X509Certificate2Collection();
        try
        {
            collection.ImportFromPem(pem);
        }
        catch (CryptographicException)
        {
            return null;
        }

        return collection.Count > 0 ? collection : null;
    }

    /// <summary>A SHA-256 pin written as base64 (44 characters, with or without a <c>sha256/</c> prefix) or 64 hex digits; null otherwise.</summary>
    public static byte[]? ParsePin(string? text)
    {
        var value = text?.Trim();
        if (string.IsNullOrEmpty(value))
        {
            return null;
        }

        if (value.StartsWith("sha256/", StringComparison.OrdinalIgnoreCase))
        {
            value = value["sha256/".Length..];
        }

        if (value.Length == 64 && value.All(char.IsAsciiHexDigit))
        {
            return Convert.FromHexString(value);
        }

        var bytes = new byte[33];
        return value.Length == 44 && Convert.TryFromBase64String(value, bytes, out var written) && written == 32 ? bytes[..32] : null;
    }

    /// <summary>The SHA-256 of a certificate's SubjectPublicKeyInfo, which is what a pin names.</summary>
    public static byte[] PublicKeyHash(X509Certificate2 certificate)
    {
        ArgumentNullException.ThrowIfNull(certificate);
        return SHA256.HashData(certificate.PublicKey.ExportSubjectPublicKeyInfo());
    }

    /// <summary>
    /// Whether the server's certificate is acceptable: with a pin, only a key that matches (whoever issued it); with a CA, a
    /// chain to that CA for server authentication and the right name; otherwise the machine's own checks with no errors at all.
    /// </summary>
    public static bool Accepts(SyslogTarget target, X509Certificate? presented, X509Chain? chain, SslPolicyErrors errors)
    {
        ArgumentNullException.ThrowIfNull(target);
        if (presented is null)
        {
            return false;
        }

        using var certificate = X509CertificateLoader.LoadCertificate(presented.GetRawCertData());
        if (ParsePin(target.CertificatePin) is { } pin)
        {
            return CryptographicOperations.FixedTimeEquals(pin, PublicKeyHash(certificate));
        }

        if (ParseAuthorities(target.CaCertificate) is { } authorities)
        {
            using (authorities.AsDisposable())
            {
                if ((errors & (SslPolicyErrors.RemoteCertificateNameMismatch | SslPolicyErrors.RemoteCertificateNotAvailable)) != 0)
                {
                    return false;
                }

                using var custom = new X509Chain();
                custom.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
                custom.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
                custom.ChainPolicy.ApplicationPolicy.Add(ServerAuthentication);
                custom.ChainPolicy.CustomTrustStore.AddRange(authorities);
                if (chain is not null)
                {
                    foreach (var element in chain.ChainElements.Skip(1))
                    {
                        custom.ChainPolicy.ExtraStore.Add(element.Certificate);
                    }
                }

                try
                {
                    return custom.Build(certificate);
                }
                finally
                {
                    foreach (var element in custom.ChainElements)
                    {
                        element.Certificate.Dispose();
                    }
                }
            }
        }

        return errors == SslPolicyErrors.None;
    }

    private static Disposer AsDisposable(this X509Certificate2Collection collection) => new(collection);

    private readonly struct Disposer(X509Certificate2Collection collection) : IDisposable
    {
        public void Dispose()
        {
            foreach (var certificate in collection)
            {
                certificate.Dispose();
            }
        }
    }
}
