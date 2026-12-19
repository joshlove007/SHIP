using System.Text.RegularExpressions;
using Ship.Broker.Core.Admin;

namespace Ship.Broker.Core.ImportExport;

/// <summary>
/// Which attributes an export may hold. Never a secret: nothing the console never reads (passwords, keys, LAPS, BitLocker,
/// security answers, authenticator secrets, <c>Admin:HiddenAttributes</c>), nothing of LAPS, BitLocker, KDS, TPM or PWM by
/// name whatever the schema says, no permissions, and no constructed attribute the console doesn't read either.
/// </summary>
internal static partial class ExportAttributes
{
    private static readonly string[] SecretPrefixes = ["msLAPS-", "ms-Mcs-AdmPwd", "msFVE-", "msKds-", "msTPM-", "pwm"];

    /// <summary>Whether <paramref name="name"/> looks like an lDAPDisplayName at all.</summary>
    public static bool IsName(string? name) => name is not null && AttributeName().IsMatch(name);

    /// <summary>Whether the name alone says it holds a secret or what goes with one.</summary>
    public static bool IsSecretByName(string name) =>
        SecretPrefixes.Any(prefix => name.StartsWith(prefix, StringComparison.OrdinalIgnoreCase)) ||
        string.Equals(name, "nTSecurityDescriptor", StringComparison.OrdinalIgnoreCase);

    /// <summary>Why <paramref name="name"/> can't be exported, or null when it can (with the schema's own spelling).</summary>
    public static (AttributeDefinition? Attribute, string? Problem) Check(string name, DirectorySchema schema, IReadOnlySet<string> neverRead)
    {
        ArgumentNullException.ThrowIfNull(schema);
        ArgumentNullException.ThrowIfNull(neverRead);
        if (neverRead.Contains(name) || IsSecretByName(name))
        {
            return (null, $"{name} is a secret, or hidden by the broker policy, so it's never exported.");
        }

        if (schema.Attribute(name) is not { } attribute)
        {
            return (null, $"{name} isn't an attribute in this directory's schema.");
        }

        if (!AdminAttributeRules.IsReadable(attribute, neverRead) || neverRead.Contains(attribute.Name) || IsSecretByName(attribute.Name))
        {
            return (null, AdminAttributeRules.SyntaxOf(attribute) == Ship.Channel.AdminAttributeSyntax.SecurityDescriptor
                ? $"{attribute.Name} holds permissions, which aren't exported."
                : $"{attribute.Name} can't be exported: Active Directory computes it when asked, or SHIP never reads it.");
        }

        return (attribute, null);
    }

    [GeneratedRegex(@"\A[A-Za-z][A-Za-z0-9-]{0,127}\z", RegexOptions.CultureInvariant)]
    private static partial Regex AttributeName();
}
