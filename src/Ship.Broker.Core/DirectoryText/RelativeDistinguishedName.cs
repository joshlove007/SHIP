using System.Globalization;
using System.Text;

namespace Ship.Broker.Core.DirectoryText;

/// <summary>Building the RDN part of a distinguished name.</summary>
public static class RelativeDistinguishedName
{
    /// <summary>RFC 4514 escaping for a value placed in a DN, like the <c>Smith\, Ann</c> in <c>CN=Smith\, Ann,OU=...</c>.</summary>
    public static string EscapeValue(string value)
    {
        ArgumentNullException.ThrowIfNull(value);
        var builder = new StringBuilder(value.Length + 8);
        for (var i = 0; i < value.Length; i++)
        {
            var c = value[i];
            if (c is '\\' or ',' or '+' or '"' or '<' or '>' or ';' or '=' ||
                (i == 0 && c is ' ' or '#') || (i == value.Length - 1 && c == ' '))
            {
                builder.Append('\\').Append(c);
            }
            else if (char.IsControl(c))
            {
                foreach (var b in Encoding.UTF8.GetBytes(c.ToString()))
                {
                    builder.Append('\\').Append(b.ToString("X2", CultureInfo.InvariantCulture));
                }
            }
            else
            {
                builder.Append(c);
            }
        }

        return builder.ToString();
    }
}
