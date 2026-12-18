using System.Text;

namespace Ship.Ldap.Filters;

internal sealed record NotFilter(LdapFilterNode Child) : LdapFilterNode
{
    internal override void Write(StringBuilder text)
    {
        text.Append("(!");
        Child.Write(text);
        text.Append(')');
    }
}
