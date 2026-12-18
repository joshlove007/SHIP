using System.Security.Cryptography;

namespace Ship.Broker.Core.Authenticator;

/// <summary>
/// One-time recovery codes: ten characters from an alphabet without look-alikes (about 50 bits each), shown as
/// <c>abcde-fghij</c>. Only hashes are stored.
/// </summary>
public static class RecoveryCodeText
{
    public const int Length = 10;
    private const string Alphabet = "abcdefghjkmnpqrstuvwxyz23456789";

    public static IReadOnlyList<string> Generate(int count)
    {
        var codes = new List<string>(count);
        while (codes.Count < count)
        {
            var shown = Shown(RandomNumberGenerator.GetString(Alphabet, Length));
            if (!codes.Contains(shown, StringComparer.Ordinal))
            {
                codes.Add(shown);
            }
        }

        return codes;
    }

    /// <summary>A normalized code as it is shown (<c>abcde-fghij</c>); other lengths stay as they are.</summary>
    public static string Shown(string normalized)
    {
        ArgumentNullException.ThrowIfNull(normalized);
        return normalized.Length == Length ? normalized[..(Length / 2)] + "-" + normalized[(Length / 2)..] : normalized;
    }

    /// <summary>What someone typed, lower case and without spaces or dashes, when it could be a recovery code; otherwise null.</summary>
    public static string? Normalize(string? typed)
    {
        if (typed is null || typed.Length > 64)
        {
            return null;
        }

        var text = new string([.. typed.Where(c => c is not (' ' or '-')).Select(char.ToLowerInvariant)]);
        return text.Length is >= 6 and <= 32 && text.All(char.IsAsciiLetterOrDigit) ? text : null;
    }
}
