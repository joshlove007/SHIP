using System.Diagnostics.CodeAnalysis;
using System.Globalization;
using System.Text;
using System.Text.Json.Nodes;

namespace Ship.Broker.Core.PwmImport;

/// <summary>
/// Reads the JSON PWM keeps inside its configuration values (questions, form fields, recovery methods). PWM writes it with
/// Gson, which is lenient, so names may be unquoted (<c>{type:"ldapAllUsers"}</c>) and strings single-quoted. Nothing else
/// that isn't JSON is accepted, and neither is anything longer or deeper than a configuration value ever needs, or a name
/// written twice.
/// </summary>
internal static class PwmJson
{
    public const int MaxLength = 64 * 1024;
    private const int MaxDepth = 16;

    public static bool TryParse(string? text, [NotNullWhen(true)] out JsonNode? node)
    {
        node = null;
        if (text is null || text.Length > MaxLength)
        {
            return false;
        }

        var reader = new Reader(text);
        try
        {
            reader.SkipSpace();
            node = reader.ReadValue(0);
            reader.SkipSpace();
            if (!reader.AtEnd || node is null)
            {
                node = null;
                return false;
            }

            return true;
        }
        catch (Exception ex) when (ex is FormatException or ArgumentException or OverflowException)
        {
            node = null;
            return false;
        }
    }

    /// <summary>A string property, or null when it's missing or not a string.</summary>
    public static string? Text(JsonNode? node, string name) =>
        node is JsonObject group && group[name] is JsonValue value && value.TryGetValue<string>(out var text) ? text : null;

    /// <summary>A whole-number property, or null when it's missing or not a whole number.</summary>
    public static long? Number(JsonNode? node, string name) =>
        node is JsonObject group && group[name] is JsonValue value && value.TryGetValue<decimal>(out var number) && number == decimal.Truncate(number) &&
        number is >= long.MinValue and <= long.MaxValue
            ? (long)number
            : null;

    /// <summary>A true/false property, or null when it's missing or isn't one.</summary>
    public static bool? Flag(JsonNode? node, string name) =>
        node is JsonObject group && group[name] is JsonValue value && value.TryGetValue<bool>(out var flag) ? flag : null;

    private sealed class Reader(string text)
    {
        private int _position;

        public bool AtEnd => _position >= text.Length;

        public void SkipSpace()
        {
            while (!AtEnd && text[_position] is ' ' or '\t' or '\r' or '\n')
            {
                _position++;
            }
        }

        public JsonNode? ReadValue(int depth)
        {
            if (depth > MaxDepth || AtEnd)
            {
                throw new FormatException();
            }

            return text[_position] switch
            {
                '{' => ReadObject(depth + 1),
                '[' => ReadArray(depth + 1),
                '"' or '\'' => JsonValue.Create(ReadString()),
                '-' or (>= '0' and <= '9') => ReadNumber(),
                _ => ReadLiteral(),
            };
        }

        private JsonObject ReadObject(int depth)
        {
            var result = new JsonObject();
            _position++;
            SkipSpace();
            if (Peek() == '}')
            {
                _position++;
                return result;
            }

            while (true)
            {
                SkipSpace();
                var name = Peek() is '"' or '\'' ? ReadString() : ReadName();
                SkipSpace();
                Expect(':');
                SkipSpace();
                // Add throws for a name written twice, which is refused rather than guessed at.
                result.Add(name, ReadValue(depth));
                SkipSpace();
                var next = Next();
                if (next == '}')
                {
                    return result;
                }

                if (next != ',')
                {
                    throw new FormatException();
                }
            }
        }

        private JsonArray ReadArray(int depth)
        {
            var result = new JsonArray();
            _position++;
            SkipSpace();
            if (Peek() == ']')
            {
                _position++;
                return result;
            }

            while (true)
            {
                SkipSpace();
                result.Add(ReadValue(depth));
                SkipSpace();
                var next = Next();
                if (next == ']')
                {
                    return result;
                }

                if (next != ',')
                {
                    throw new FormatException();
                }
            }
        }

        private string ReadString()
        {
            var quote = Next();
            var result = new StringBuilder();
            while (true)
            {
                var c = Next();
                if (c == quote)
                {
                    return result.ToString();
                }

                if (c != '\\')
                {
                    result.Append(c);
                    continue;
                }

                var escaped = Next();
                switch (escaped)
                {
                    case '"' or '\'' or '\\' or '/':
                        result.Append(escaped);
                        break;
                    case 'b':
                        result.Append('\b');
                        break;
                    case 'f':
                        result.Append('\f');
                        break;
                    case 'n':
                        result.Append('\n');
                        break;
                    case 'r':
                        result.Append('\r');
                        break;
                    case 't':
                        result.Append('\t');
                        break;
                    case 'u' when _position + 4 <= text.Length:
                        result.Append((char)int.Parse(text.AsSpan(_position, 4), NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture));
                        _position += 4;
                        break;
                    default:
                        throw new FormatException();
                }
            }
        }

        private string ReadName()
        {
            var start = _position;
            while (!AtEnd && (char.IsAsciiLetterOrDigit(text[_position]) || text[_position] is '_' or '$' or '-' or '.'))
            {
                _position++;
            }

            return _position > start ? text[start.._position] : throw new FormatException();
        }

        private JsonValue ReadNumber()
        {
            var start = _position;
            while (!AtEnd && (char.IsAsciiDigit(text[_position]) || text[_position] is '-' or '+' or '.' or 'e' or 'E'))
            {
                _position++;
            }

            return decimal.TryParse(text.AsSpan(start, _position - start), NumberStyles.Float, CultureInfo.InvariantCulture, out var number)
                ? JsonValue.Create(number)
                : throw new FormatException();
        }

        private JsonValue? ReadLiteral()
        {
            var word = ReadName();
            return word switch
            {
                "true" => JsonValue.Create(true),
                "false" => JsonValue.Create(false),
                "null" => null,
                _ => throw new FormatException(),
            };
        }

        private char Peek() => AtEnd ? throw new FormatException() : text[_position];

        private char Next() => AtEnd ? throw new FormatException() : text[_position++];

        private void Expect(char expected)
        {
            if (Next() != expected)
            {
                throw new FormatException();
            }
        }
    }
}
