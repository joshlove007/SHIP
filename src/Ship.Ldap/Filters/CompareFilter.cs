using System.Text;

namespace Ship.Ldap.Filters;

/// <summary><c>(attr=value)</c>, <c>~=</c>, <c>&gt;=</c> or <c>&lt;=</c>.</summary>
internal sealed record CompareFilter(string Attribute, FilterOperator Operator, byte[] Value) : LdapFilterNode
{
    public string Text => Encoding.UTF8.GetString(Value);

    internal override void Write(StringBuilder text)
    {
        text.Append('(').Append(Attribute).Append(Operator switch
        {
            FilterOperator.Approximate => "~=",
            FilterOperator.GreaterOrEqual => ">=",
            FilterOperator.LessOrEqual => "<=",
            _ => "=",
        });
        WriteValue(text, Value);
        text.Append(')');
    }
}
