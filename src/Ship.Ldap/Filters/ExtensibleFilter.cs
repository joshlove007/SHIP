using System.Text;

namespace Ship.Ldap.Filters;

/// <summary><c>(attr:dn:rule:=value)</c>, for example Active Directory's bitwise and in-chain matching rules.</summary>
internal sealed record ExtensibleFilter(string? Attribute, bool DnAttributes, string? MatchingRule, byte[] Value) : LdapFilterNode
{
    public string Text => Encoding.UTF8.GetString(Value);

    internal override void Write(StringBuilder text)
    {
        text.Append('(').Append(Attribute);
        if (DnAttributes)
        {
            text.Append(":dn");
        }

        if (MatchingRule is not null)
        {
            text.Append(':').Append(MatchingRule);
        }

        text.Append(":=");
        WriteValue(text, Value);
        text.Append(')');
    }
}
