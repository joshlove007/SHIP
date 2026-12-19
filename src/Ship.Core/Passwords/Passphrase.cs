using System.Globalization;
using System.Security.Cryptography;

namespace Ship.Core.Passwords;

/// <summary>
/// Passphrases that are easy for a child to type and remember: three short words and a two-digit number, joined with
/// hyphens, such as <c>Otter-Lamp-Brick-47</c>. The words come from a fixed list of plain, friendly words (none of them common
/// passwords, names, months or seasons), picked with a cryptographic random number generator. Upper and lower case
/// letters, a digit and a symbol are always in it, so it also meets Windows' complexity rule where a kids' password policy
/// doesn't turn that off.
/// </summary>
public static class Passphrase
{
    /// <summary>How many words a passphrase has.</summary>
    public const int Words = 3;

    private static readonly string[] WordList =
    [
        "acorn", "anchor", "apple", "arrow", "badge", "bagel", "basket", "beach", "bell", "bench", "berry", "bike", "blanket", "boat",
        "bottle", "brick", "bridge", "brush", "bubble", "bucket", "cabin", "cactus", "camel", "candle", "canoe", "carpet", "carrot",
        "castle", "cello", "chalk", "cherry", "chimney", "circle", "cloud", "clover", "comet", "compass", "crayon", "cricket", "crown",
        "cubby", "daisy", "desert", "dolphin", "donut", "drum", "eagle", "easel", "elbow", "engine", "feather", "fern", "fiddle",
        "finch", "flute", "forest", "fossil", "fox", "garden", "gecko", "glove", "goose", "grape", "gravel", "harbor", "harp",
        "hedge", "helmet", "heron", "hill", "honey", "igloo", "island", "jacket", "jelly", "kayak", "kettle", "kite", "koala",
        "ladder", "lamp", "lantern", "lemon", "lily", "lizard", "lobster", "magnet", "mango", "maple", "meadow", "melon", "mitten",
        "moose", "mountain", "muffin", "noodle", "oak", "ocean", "olive", "otter", "owl", "paddle", "panda", "parrot", "pebble",
        "pencil", "penguin", "piano", "pickle", "pillow", "pine", "planet", "plum", "pocket", "pond", "popcorn", "puddle", "pumpkin",
        "quilt", "rainbow", "raft", "river", "robot", "rocket", "saddle", "sail", "sandal", "scarf", "seal", "shell", "sled",
        "snail", "sock", "sparrow", "sponge", "squash", "star", "stone", "stream", "sunflower", "swing", "teapot", "tent", "toast",
        "tomato", "tractor", "trumpet", "tulip", "turtle", "valley", "violin", "wagon", "walnut", "whale", "whistle", "willow",
        "window", "yogurt", "zebra",
    ];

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
