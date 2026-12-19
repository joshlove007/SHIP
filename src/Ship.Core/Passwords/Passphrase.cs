using System.Globalization;
using System.Security.Cryptography;

namespace Ship.Core.Passwords;

/// <summary>
/// Passphrases that are easy for a child to type and remember: four short words and a two-digit number, joined with
/// hyphens, such as <c>Otter-Lamp-Brick-Kite-47</c>. The words come from a vetted list of over a thousand short ones
/// (<see cref="Vocabulary"/>), picked with a cryptographic random number generator, so a passphrase holds about 47 bits.
/// Upper and lower case letters, a digit and a symbol are always in it, so it also meets Windows' complexity rule where a
/// kids' password policy doesn't turn that off.
/// </summary>
public static partial class Passphrase
{
    /// <summary>How many words a passphrase has.</summary>
    public const int Words = 4;

    /// <summary>The words passphrases are picked from.</summary>
    public static IReadOnlyList<string> Vocabulary => WordList;

    /// <summary>A new passphrase.</summary>
    public static string Generate()
    {
        var parts = new List<string>(Words + 1);
        while (parts.Count < Words)
        {
            var word = WordList[RandomNumberGenerator.GetInt32(WordList.Length)];
            if (!parts.Contains(word, StringComparer.OrdinalIgnoreCase))
            {
                parts.Add(char.ToUpperInvariant(word[0]) + word[1..]);
            }
        }

        parts.Add(RandomNumberGenerator.GetInt32(10, 100).ToString(CultureInfo.InvariantCulture));
        return string.Join('-', parts);
    }
}
