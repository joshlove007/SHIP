using System.Globalization;
using System.Text;

namespace Ship.Broker.Core.DirectoryText;

/// <summary>Reading values out of a distinguished name.</summary>
public static class DistinguishedNames
{
    /// <summary>The value of the first RDN, unescaped: <c>CN=Smith\, Ann,OU=Staff,...</c> gives <c>Smith, Ann</c>.</summary>
    public static string FirstValue(string distinguishedName)
    {
        ArgumentNullException.ThrowIfNull(distinguishedName);
        var equals = distinguishedName.IndexOf('=', StringComparison.Ordinal);
        if (equals < 0)
        {
            return distinguishedName;
        }

        var builder = new StringBuilder();
        var pendingBytes = new List<byte>();
        void FlushBytes()
        {
            if (pendingBytes.Count > 0)
            {
                builder.Append(Encoding.UTF8.GetString([.. pendingBytes]));
                pendingBytes.Clear();
            }
        }

        for (var i = equals + 1; i < distinguishedName.Length; i++)
        {
            var c = distinguishedName[i];
            if (c is ',' or '+')
            {
                break;
            }

            if (c == '\\' && i + 1 < distinguishedName.Length)
            {
                // "\4A" is a hex-encoded UTF-8 byte; "\," is an escaped character.
                if (i + 2 < distinguishedName.Length && Uri.IsHexDigit(distinguishedName[i + 1]) && Uri.IsHexDigit(distinguishedName[i + 2]))
                {
                    pendingBytes.Add(byte.Parse(distinguishedName.AsSpan(i + 1, 2), NumberStyles.HexNumber, CultureInfo.InvariantCulture));
                    i += 2;
                    continue;
                }

                FlushBytes();
                builder.Append(distinguishedName[i + 1]);
                i++;
                continue;
            }

            FlushBytes();
            builder.Append(c);
        }

        FlushBytes();
        return builder.ToString().Trim();
    }
}
