using System.Net;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;
using Ship.Core.Directory;

namespace Ship.Ldap;

/// <summary>
/// Where the directory is and who SHIP binds as, for direct LDAP mode. Nothing here is secret: the service account's
/// password only ever comes from <see cref="BindPasswordFile"/>, never from these settings.
/// </summary>
public sealed partial record LdapConnectionSettings
{
    public const int MaxDnLength = 1024;

    public DirectoryFlavor Flavor { get; init; } = DirectoryFlavor.ActiveDirectory;

    /// <summary>The server's DNS name (or IP address) as its certificate names it.</summary>
    public string Server { get; init; } = string.Empty;

    /// <summary>0 means the usual port for <see cref="Security"/>: 636 for LDAPS, 389 for StartTLS.</summary>
    public int Port { get; init; }

    public LdapSecurity Security { get; init; } = LdapSecurity.Ldaps;

    /// <summary>Where users, groups and OUs live, for example <c>DC=example,DC=com</c>.</summary>
    public string BaseDn { get; init; } = string.Empty;

    /// <summary>The distinguished name of the service account SHIP binds as.</summary>
    public string BindDn { get; init; } = string.Empty;

    /// <summary>
    /// A PEM file with the certificate authority (or authorities) that issued the server's certificate, for a private CA.
    /// Empty means the container's usual trusted roots.
    /// </summary>
    public string? CaCertificateFile { get; init; }

    /// <summary>OpenLDAP only: the ppolicy entry with the default password policy, for the change-password checklist.</summary>
    public string? PasswordPolicyDn { get; init; }

    [JsonIgnore]
    public int EffectivePort => Port > 0 ? Port : Security == LdapSecurity.Ldaps ? 636 : 389;

    [JsonIgnore]
    public bool IsActiveDirectory => Flavor is DirectoryFlavor.ActiveDirectory or DirectoryFlavor.Samba;

    /// <summary>The DNS domain the base DN names (<c>DC=example,DC=com</c> is <c>example.com</c>), or null when it has no DC parts.</summary>
    [JsonIgnore]
    public string? DnsDomain
    {
        get
        {
            var parts = LdapDn.Split(BaseDn)
                .Where(rdn => rdn.StartsWith("DC=", StringComparison.OrdinalIgnoreCase))
                .Select(rdn => rdn[3..].Trim())
                .ToList();
            return parts.Count > 0 ? string.Join('.', parts).ToLowerInvariant() : null;
        }
    }

    /// <summary>What's wrong with these settings, in plain words; empty when they can be used.</summary>
    public IReadOnlyList<string> Problems()
    {
        var problems = new List<string>();
        if (!Enum.IsDefined(Flavor))
        {
            problems.Add("Choose the kind of directory.");
        }

        if (!Enum.IsDefined(Security))
        {
            problems.Add("Choose LDAPS or StartTLS.");
        }

        if (string.IsNullOrWhiteSpace(Server) || Server.Length > 253 || !(HostName().IsMatch(Server) || IPAddress.TryParse(Server, out _)) ||
            // An IPv4 address must be plain decimal: .NET reads 192.168.010.5 as 192.168.8.5.
            (Ship.Core.Network.NetworkRanges.LooksLikeIPv4(Server) && Ship.Core.Network.NetworkRanges.ParseAddress(Server) is null))
        {
            problems.Add("Enter the server's name, for example dc1.example.com, without ldap:// or a port.");
        }

        if (Port is < 0 or > 65535)
        {
            problems.Add("The port must be between 1 and 65535.");
        }

        if (!IsDistinguishedName(BaseDn))
        {
            problems.Add("Enter the base DN, for example DC=example,DC=com.");
        }

        if (!IsDistinguishedName(BindDn))
        {
            problems.Add("Enter the service account's distinguished name, for example CN=svc-ship,OU=Service Accounts,DC=example,DC=com.");
        }

        if (CaCertificateFile is { Length: > 0 } ca && (!Path.IsPathFullyQualified(ca) || ca.Any(char.IsControl)))
        {
            problems.Add("The CA certificate file must be a full path, for example /config/ldap-ca.pem.");
        }

        if (PasswordPolicyDn is { Length: > 0 } policy && !IsDistinguishedName(policy))
        {
            problems.Add("The password policy entry must be a distinguished name.");
        }

        return problems;
    }

    /// <summary>
    /// Whether <paramref name="value"/> reads as a distinguished name: RDNs of <c>attribute=value</c> separated by unescaped
    /// commas, with attribute names (or OIDs) and non-empty values.
    /// </summary>
    public static bool IsDistinguishedName(string? value)
    {
        if (string.IsNullOrWhiteSpace(value) || value.Length > MaxDnLength || value.Any(char.IsControl))
        {
            return false;
        }

        foreach (var rdn in LdapDn.Split(value))
        {
            var equals = rdn.IndexOf('=', StringComparison.Ordinal);
            if (equals <= 0 || equals == rdn.Length - 1 || !AttributeType().IsMatch(rdn[..equals].Trim()))
            {
                return false;
            }
        }

        return true;
    }

    public static JsonSerializerOptions JsonOptions { get; } = new(JsonSerializerDefaults.Web)
    {
        WriteIndented = true,
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
        Converters = { new JsonStringEnumConverter(allowIntegerValues: false) },
    };

    [GeneratedRegex(@"\A[A-Za-z0-9]([A-Za-z0-9-]{0,62})(\.[A-Za-z0-9]([A-Za-z0-9-]{0,62}))*\z", RegexOptions.CultureInvariant)]
    private static partial Regex HostName();

    [GeneratedRegex(@"\A([A-Za-z][A-Za-z0-9-]{0,63}|[0-9]+(\.[0-9]+)+)\z", RegexOptions.CultureInvariant)]
    private static partial Regex AttributeType();
}
