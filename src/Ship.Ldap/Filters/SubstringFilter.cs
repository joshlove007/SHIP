using System.Text;

namespace Ship.Ldap.Filters;

/// <summary><c>(attr=initial*any*final)</c>, with at least one <c>*</c>.</summary>
internal sealed record SubstringFilter(string Attribute, byte[]? Initial, IReadOnlyList<byte[]> Any, byte[]? Final) : LdapFilterNode
{
    internal override void Write(StringBuilder text)
    {
        text.Append('(').Append(Attribute).Append('=');
        if (Initial is not null)
        {
            WriteValue(text, Initial);
        }

        text.Append('*');
        foreach (var part in Any)
        {
            WriteValue(text, part);
            text.Append('*');
        }

        if (Final is not null)
        {
            WriteValue(text, Final);
        }

        text.Append(')');
    }
}
