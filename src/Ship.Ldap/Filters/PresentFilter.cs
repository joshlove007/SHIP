using System.Text;

namespace Ship.Ldap.Filters;

/// <summary><c>(attr=*)</c>.</summary>
internal sealed record PresentFilter(string Attribute) : LdapFilterNode
{
    internal override void Write(StringBuilder text) => text.Append('(').Append(Attribute).Append("=*)");
}
