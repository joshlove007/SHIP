using System.Text;

namespace Ship.Ldap.Filters;

internal sealed record AndFilter(IReadOnlyList<LdapFilterNode> Children) : LdapFilterNode
{
    internal override void Write(StringBuilder text)
    {
        text.Append("(&");
        foreach (var child in Children)
        {
            child.Write(text);
        }

        text.Append(')');
    }
}
