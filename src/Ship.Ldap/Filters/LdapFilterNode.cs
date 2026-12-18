using System.Text;

namespace Ship.Ldap.Filters;

/// <summary>
/// An LDAP search filter (RFC 4515) as a tree, so SHIP can rewrite the filters Ship.Broker.Core builds for Active Directory
/// into another directory's schema. Values are raw bytes; <see cref="ToString"/> escapes them again.
/// </summary>
internal abstract record LdapFilterNode
{
    /// <summary>The absolute true filter <c>(&amp;)</c> of RFC 4526.</summary>
    public static LdapFilterNode True { get; } = new AndFilter([]);

    /// <summary>The absolute false filter <c>(|)</c> of RFC 4526.</summary>
    public static LdapFilterNode False { get; } = new OrFilter([]);

    public static LdapFilterNode Equal(string attribute, string value) => new CompareFilter(attribute, FilterOperator.Equal, Encoding.UTF8.GetBytes(value));

    public sealed override string ToString()
    {
        var text = new StringBuilder();
        Write(text);
        return text.ToString();
    }

    internal abstract void Write(StringBuilder text);

    /// <summary>Escapes a value for a filter: the special characters, and every byte that isn't printable ASCII.</summary>
    internal static void WriteValue(StringBuilder text, ReadOnlySpan<byte> value)
    {
        foreach (var b in value)
        {
            if (b is < 0x20 or > 0x7E or (byte)'*' or (byte)'(' or (byte)')' or (byte)'\\')
            {
                text.Append('\\').Append(b.ToString("x2", System.Globalization.CultureInfo.InvariantCulture));
            }
            else
            {
                text.Append((char)b);
            }
        }
    }
}
