using System.Text;

namespace Ship.Ldap.Client;

/// <summary>
/// One change to an attribute (or, for an add, one attribute of the new entry). Values may be passwords or personal data,
/// so <see cref="ToString"/> names the attribute only.
/// </summary>
internal sealed record LdapModification(LdapModificationKind Kind, string Attribute, IReadOnlyList<byte[]> Values)
{
    public static LdapModification Replace(string attribute, params string[] values) =>
        new(LdapModificationKind.Replace, attribute, [.. values.Select(Encoding.UTF8.GetBytes)]);

    public static LdapModification Replace(string attribute, byte[]? value) =>
        new(LdapModificationKind.Replace, attribute, value is null ? [] : [value]);

    public static LdapModification Add(string attribute, params string[] values) =>
        new(LdapModificationKind.Add, attribute, [.. values.Select(Encoding.UTF8.GetBytes)]);

    public static LdapModification Delete(string attribute, params string[] values) =>
        new(LdapModificationKind.Delete, attribute, [.. values.Select(Encoding.UTF8.GetBytes)]);

    public override string ToString() => $"{Kind} {Attribute}";
}
