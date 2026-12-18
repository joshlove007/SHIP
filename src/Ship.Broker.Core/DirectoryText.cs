using System.Globalization;
using System.Text;

namespace Ship.Broker.Core;

/// <summary>Cleans up what someone typed as their username.</summary>
public static class LoginName
{
    public const int MaxLength = 256;

    /// <summary>Accepts <c>user</c>, <c>DOMAIN\user</c> and <c>user@domain</c>; returns the name to look up, or null.</summary>
    public static string? Normalize(string? input)
    {
        var value = input?.Trim();
        if (string.IsNullOrEmpty(value) || value.Length > MaxLength || value.Any(char.IsControl))
        {
            return null;
        }

        var slash = value.IndexOf('\\', StringComparison.Ordinal);
        if (slash >= 0)
        {
            value = value[(slash + 1)..];
        }

        return value.Length == 0 || value.Contains('\\', StringComparison.Ordinal) ? null : value;
    }
}

/// <summary>RFC 4515 escaping for values placed inside an LDAP filter.</summary>
public static class LdapFilter
{
    public static string Escape(string value)
    {
        ArgumentNullException.ThrowIfNull(value);
        var builder = new StringBuilder(value.Length);
        foreach (var c in value)
        {
            builder.Append(c switch
            {
                '\\' => @"\5c",
                '*' => @"\2a",
                '(' => @"\28",
                ')' => @"\29",
                '\0' => @"\00",
                _ => c.ToString(),
            });
        }

        return builder.ToString();
    }
}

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

public static class PhotoData
{
    /// <summary>Larger photos aren't sent to the portal; they're shown as initials instead.</summary>
    public const int MaxBytes = 2 * 1024 * 1024;

    public static string? ToDataUrl(ReadOnlySpan<byte> photo)
    {
        if (photo.IsEmpty || photo.Length > MaxBytes)
        {
            return null;
        }

        var type = photo switch
        {
            [0x89, 0x50, 0x4E, 0x47, ..] => "image/png",
            [0x47, 0x49, 0x46, ..] => "image/gif",
            _ => "image/jpeg",
        };
        return $"data:{type};base64,{Convert.ToBase64String(photo)}";
    }
}

public static class AccountPolicy
{
    // The built-in Administrator (500), Guest (501) and krbtgt (502) never sign in through SHIP. Administrator is the
    // classic password-spraying target because it never locks out.
    private static readonly HashSet<string> DeniedRids = ["500", "501", "502"];

    public static bool CanSignIn(DirectoryAccount account)
    {
        ArgumentNullException.ThrowIfNull(account);
        var rid = account.Sid[(account.Sid.LastIndexOf('-') + 1)..];
        return account.IsEnabled && !account.SamAccountName.EndsWith('$') && !DeniedRids.Contains(rid);
    }
}
