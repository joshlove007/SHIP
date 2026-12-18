using System.Text;
using Microsoft.Win32.SafeHandles;

namespace Ship.Broker.Core.PasswordQuality;

/// <summary>
/// Looks a SHA-1 hash up in a copy of Have I Been Pwned's passwords made with its downloader
/// (<c>haveibeenpwned-downloader</c>): either the single file of <c>HASH:COUNT</c> lines sorted by hash (tens of gigabytes,
/// searched by binary search, so only a few kilobytes are read per lookup), or the folder of one file per 5-character
/// prefix with <c>SUFFIX:COUNT</c> lines. Only SHA-1 files work; the downloader's NTLM files are refused.
/// </summary>
public static class PwnedPasswordsFile
{
    public const int HashLength = 40;
    public const int PrefixLength = 5;

    // Below this many bytes the search reads line by line instead of halving again.
    private const long ScanWindow = 2048;

    // A line is a 40-character hash, a colon, a count and a line break: well under this.
    private const int MaxLineBytes = 128;

    /// <summary>How many times the password with SHA-1 <paramref name="hash"/> (40 hex characters) was seen; 0 when it's not in the file.</summary>
    /// <exception cref="IOException">The file or folder can't be read.</exception>
    /// <exception cref="InvalidDataException">The file isn't a SHA-1 hash file in the downloader's format.</exception>
    /// <exception cref="UnauthorizedAccessException">The service may not read it.</exception>
    public static long Find(string path, ReadOnlySpan<char> hash)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(path);
        if (hash.Length != HashLength)
        {
            throw new ArgumentException("A SHA-1 hash is 40 hex characters.", nameof(hash));
        }

        // Checked before anything touches the path: even asking whether a network path exists connects to that machine.
        path = Settings.LocalFilePath.EnsureLocal(path);
        if (Directory.Exists(path))
        {
            return FindInRangeFolder(path, hash);
        }

        if (!File.Exists(path))
        {
            throw new FileNotFoundException("The hash file doesn't exist.", path);
        }

        using var handle = File.OpenHandle(path, FileMode.Open, FileAccess.Read, FileShare.Read, FileOptions.RandomAccess);
        return FindInSortedFile(handle, hash);
    }

    private static long FindInRangeFolder(string folder, ReadOnlySpan<char> hash)
    {
        if (!IsHex(hash))
        {
            throw new ArgumentException("A SHA-1 hash is 40 hex characters.", nameof(hash));
        }

        // The prefix's file is checked like the folder: a link there could lead off this machine too.
        var file = Settings.LocalFilePath.EnsureLocal(Path.Combine(folder, string.Concat(hash[..PrefixLength], ".txt")));
        if (!File.Exists(file))
        {
            throw new FileNotFoundException("The folder has no file for this hash's prefix, so the download may be incomplete.", file);
        }

        var suffix = hash[PrefixLength..];
        foreach (var line in File.ReadLines(file))
        {
            if (line.Length == 0)
            {
                continue;
            }

            var (lineHash, count) = Parse(line);
            var target = lineHash.Length == HashLength ? hash : suffix;
            if (lineHash.Length != target.Length)
            {
                throw new InvalidDataException(Unexpected(lineHash.Length));
            }

            if (lineHash.Equals(target, StringComparison.OrdinalIgnoreCase))
            {
                return count;
            }
        }

        return 0;
    }

    private static long FindInSortedFile(SafeFileHandle handle, ReadOnlySpan<char> hash)
    {
        var length = RandomAccess.GetLength(handle);
        var buffer = new byte[MaxLineBytes];
        long low = 0, high = length;

        // low is always the start of a line; the line with the hash, if any, starts before high.
        while (high - low > ScanWindow)
        {
            var middle = low + ((high - low) / 2);
            var start = NextLineStart(handle, middle, buffer);
            if (start < 0 || start >= high)
            {
                high = middle;
                continue;
            }

            var (lineHash, count, next) = ReadLine(handle, start, length, buffer);
            var comparison = Compare(lineHash, hash);
            if (comparison == 0)
            {
                return count;
            }

            if (comparison < 0)
            {
                low = next;
            }
            else
            {
                high = start;
            }
        }

        for (var position = low; position < high && position < length;)
        {
            var (lineHash, count, next) = ReadLine(handle, position, length, buffer);
            var comparison = Compare(lineHash, hash);
            if (comparison == 0)
            {
                return count;
            }

            if (comparison > 0)
            {
                break;
            }

            position = next;
        }

        return 0;
    }

    // The first line that starts at or after position, or -1 when there's none.
    private static long NextLineStart(SafeFileHandle handle, long position, byte[] buffer)
    {
        if (position == 0)
        {
            return 0;
        }

        var offset = position - 1;
        while (true)
        {
            var read = RandomAccess.Read(handle, buffer, offset);
            if (read == 0)
            {
                return -1;
            }

            var newline = Array.IndexOf(buffer, (byte)'\n', 0, read);
            if (newline >= 0)
            {
                return offset + newline + 1;
            }

            offset += read;
        }
    }

    private static (string Hash, long Count, long Next) ReadLine(SafeFileHandle handle, long start, long length, byte[] buffer)
    {
        var read = RandomAccess.Read(handle, buffer, start);
        var newline = Array.IndexOf(buffer, (byte)'\n', 0, read);
        if (newline < 0 && start + read < length)
        {
            throw new InvalidDataException("A line in the hash file is far longer than a hash and a count.");
        }

        var end = newline < 0 ? read : newline;
        var text = Encoding.ASCII.GetString(buffer, 0, end).TrimEnd('\r');
        var (hash, count) = Parse(text);
        if (hash.Length != HashLength)
        {
            throw new InvalidDataException(Unexpected(hash.Length));
        }

        return (hash, count, start + end + 1);
    }

    private static (string Hash, long Count) Parse(string line)
    {
        var colon = line.IndexOf(':', StringComparison.Ordinal);
        if (colon <= 0 || !long.TryParse(line.AsSpan(colon + 1).Trim(), System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out var count) ||
            !IsHex(line.AsSpan(0, colon)))
        {
            throw new InvalidDataException("The hash file has a line that isn't HASH:COUNT, so it isn't in the Have I Been Pwned downloader's format.");
        }

        return (line[..colon], count);
    }

    private static string Unexpected(int length) => length == 32
        ? "The hash file holds NTLM hashes. SHIP needs the SHA-1 file (run the downloader without -n)."
        : $"The hash file has a hash of {length} characters, but SHA-1 hashes have {HashLength}.";

    private static int Compare(string lineHash, ReadOnlySpan<char> hash) =>
        lineHash.AsSpan().CompareTo(hash, StringComparison.OrdinalIgnoreCase);

    private static bool IsHex(ReadOnlySpan<char> text)
    {
        foreach (var c in text)
        {
            if (!char.IsAsciiHexDigit(c))
            {
                return false;
            }
        }

        return true;
    }
}
