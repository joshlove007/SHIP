using System.Text;

namespace Ship.Broker.Core.Settings;

/// <summary>Reads policy.json, telling "there is no file" apart from "the file can't be read".</summary>
public static class PolicyFileText
{
    /// <summary>
    /// The file's text, or null only when it (or its folder) doesn't exist. Anything else, such as access denied or a file
    /// another program holds open, throws, so the caller treats the policy as unreadable instead of as empty (File.Exists
    /// would say false for those too, which would quietly apply the defaults).
    /// </summary>
    /// <exception cref="IOException">The file is there but can't be read.</exception>
    /// <exception cref="UnauthorizedAccessException">The file can't be read with these rights.</exception>
    public static string? ReadIfPresent(string path)
    {
        ArgumentException.ThrowIfNullOrEmpty(path);
        try
        {
            return File.ReadAllText(path, Encoding.UTF8);
        }
        catch (Exception ex) when (ex is FileNotFoundException or DirectoryNotFoundException)
        {
            return null;
        }
    }
}