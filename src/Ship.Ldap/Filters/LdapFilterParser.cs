using System.Globalization;
using System.Text;

namespace Ship.Ldap.Filters;

/// <summary>
/// Reads an LDAP filter string (RFC 4515, plus the empty <c>(&amp;)</c> and <c>(|)</c> of RFC 4526) into a tree. Strict:
/// anything malformed is refused rather than guessed at.
/// </summary>
internal static class LdapFilterParser
{
    private const int MaxDepth = 32;
    private const int MaxLength = 64 * 1024;

    /// <exception cref="FormatException">The text isn't a well-formed filter.</exception>
    public static LdapFilterNode Parse(string filter)
    {
        ArgumentNullException.ThrowIfNull(filter);
        if (filter.Length > MaxLength)
        {
            throw new FormatException("The filter is too long.");
        }

        var position = 0;
        var node = ParseFilter(filter, ref position, depth: 0);
        return position == filter.Length ? node : throw Malformed(filter, position);
    }

    private static LdapFilterNode ParseFilter(string text, ref int position, int depth)
    {
        if (depth > MaxDepth)
        {
            throw new FormatException("The filter is nested too deeply.");
        }

        Expect(text, ref position, '(');
        if (position >= text.Length)
        {
            throw Malformed(text, position);
        }

        LdapFilterNode node;
        switch (text[position])
        {
            case '&':
                position++;
                node = new AndFilter(ParseList(text, ref position, depth));
                break;
            case '|':
                position++;
                node = new OrFilter(ParseList(text, ref position, depth));
                break;
            case '!':
                position++;
                node = new NotFilter(ParseFilter(text, ref position, depth + 1));
                break;
            default:
                node = ParseItem(text, ref position);
                break;
        }

        Expect(text, ref position, ')');
        return node;
    }

    private static List<LdapFilterNode> ParseList(string text, ref int position, int depth)
    {
        var children = new List<LdapFilterNode>();
        while (position < text.Length && text[position] == '(')
        {
            children.Add(ParseFilter(text, ref position, depth + 1));
        }

        return children;
    }

    private static LdapFilterNode ParseItem(string text, ref int position)
    {
        var start = position;
        var end = text.IndexOf(')', start);
        if (end < 0)
        {
            throw Malformed(text, start);
        }

        var item = text[start..end];
        position = end;

        var extensible = item.IndexOf(":=", StringComparison.Ordinal);
        var equals = item.IndexOf('=', StringComparison.Ordinal);
        if (equals <= 0)
        {
            throw Malformed(text, start);
        }

        if (extensible >= 0 && equals == extensible + 1)
        {
            return ParseExtensible(item[..extensible], item[(extensible + 2)..], text, start);
        }

        var op = FilterOperator.Equal;
        var attribute = item[..equals];
        if (attribute.EndsWith('~'))
        {
            op = FilterOperator.Approximate;
        }
        else if (attribute.EndsWith('>'))
        {
            op = FilterOperator.GreaterOrEqual;
        }
        else if (attribute.EndsWith('<'))
        {
            op = FilterOperator.LessOrEqual;
        }

        if (op != FilterOperator.Equal)
        {
            attribute = attribute[..^1];
        }

        CheckAttribute(attribute, text, start);
        var value = item[(equals + 1)..];
        if (op != FilterOperator.Equal)
        {
            return value.Contains('*', StringComparison.Ordinal) ? throw Malformed(text, start) : new CompareFilter(attribute, op, Unescape(value));
        }

        if (value == "*")
        {
            return new PresentFilter(attribute);
        }

        if (!value.Contains('*', StringComparison.Ordinal))
        {
            return new CompareFilter(attribute, op, Unescape(value));
        }

        var parts = value.Split('*');
        return new SubstringFilter(
            attribute,
            parts[0].Length > 0 ? Unescape(parts[0]) : null,
            [.. parts[1..^1].Select(part => part.Length > 0 ? Unescape(part) : throw Malformed(text, start))],
            parts[^1].Length > 0 ? Unescape(parts[^1]) : null);
    }

    private static ExtensibleFilter ParseExtensible(string left, string value, string text, int start)
    {
        // attr[:dn][:rule] or [:dn]:rule
        var pieces = left.Split(':');
        var attribute = pieces[0].Length > 0 ? pieces[0] : null;
        if (attribute is not null)
        {
            CheckAttribute(attribute, text, start);
        }

        var dn = false;
        string? rule = null;
        foreach (var piece in pieces.Skip(1))
        {
            if (string.Equals(piece, "dn", StringComparison.OrdinalIgnoreCase) && !dn && rule is null)
            {
                dn = true;
            }
            else if (rule is null && IsOid(piece))
            {
                rule = piece;
            }
            else
            {
                throw Malformed(text, start);
            }
        }

        if (attribute is null && rule is null)
        {
            throw Malformed(text, start);
        }

        return new ExtensibleFilter(attribute, dn, rule, Unescape(value));
    }

    private static void CheckAttribute(string attribute, string text, int start)
    {
        // An attribute description: a name (letters, digits, hyphens) or an OID, with optional ;options.
        var name = attribute.Split(';')[0];
        var ok = name.Length is > 0 and <= 128 &&
                 ((char.IsAsciiLetter(name[0]) && name.All(c => char.IsAsciiLetterOrDigit(c) || c == '-')) || IsOid(name));
        if (!ok)
        {
            throw Malformed(text, start);
        }
    }

    private static bool IsOid(string value) =>
        value.Length > 0 && value.Split('.') is { Length: > 1 } parts && parts.All(part => part.Length > 0 && part.All(char.IsAsciiDigit));

    private static byte[] Unescape(string value)
    {
        var bytes = new List<byte>(value.Length);
        var run = 0;
        for (var i = 0; i < value.Length; i++)
        {
            var c = value[i];
            if (c is '(' or ')' or '\0')
            {
                throw new FormatException("A filter value has an unescaped special character.");
            }

            if (c != '\\')
            {
                continue;
            }

            bytes.AddRange(Encoding.UTF8.GetBytes(value[run..i]));
            if (i + 2 >= value.Length)
            {
                throw new FormatException("A filter value ends in the middle of an escape.");
            }

            if (!byte.TryParse(value.AsSpan(i + 1, 2), NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture, out var b))
            {
                throw new FormatException("A filter value has an escape that isn't two hex digits.");
            }

            bytes.Add(b);
            i += 2;
            run = i + 1;
        }

        bytes.AddRange(Encoding.UTF8.GetBytes(value[run..]));
        return [.. bytes];
    }
    private static void Expect(string text, ref int position, char expected)
    {
        if (position >= text.Length || text[position] != expected)
        {
            throw Malformed(text, position);
        }

        position++;
    }

    private static FormatException Malformed(string text, int position) =>
        new($"The filter isn't well-formed at position {Math.Min(position, text.Length)}.");
}
