namespace Ship.Broker.Core.Settings;

/// <summary>
/// Paths the policy names (such as the breached-password hash file) are only ever read from a local disk of the machine
/// SHIP runs on: on Windows a drive letter (<c>C:\HIBP\pwned.txt</c>), elsewhere an absolute path. A UNC path
/// (<c>\\host\share</c>), a device or extended-length path (<c>\\.\</c>, <c>\\?\</c>), a network drive, or a link
/// (symbolic link, junction, mount point) that may lead to one would make the broker, running as the domain controller's computer account, open a connection to
/// another machine and sign in to it, which an attacker could relay. So they're refused when the policy is checked and
/// again right before every read (policy.json can be edited by hand).
/// </summary>
public static class LocalFilePath
{
    public const string Problem = "Use a path on a local drive of this server, like C:\\HIBP\\pwnedpasswords.txt. Network paths (\\\\server\\share) aren't allowed.";

    public const string LinkProblem = "The path goes through a link (a symbolic link, junction or mount point), so SHIP doesn't read it. Use plain local folders and files.";

    /// <summary>Whether <paramref name="path"/> is written as a local path, without touching the file system.</summary>
    public static bool IsLocal(string? path)
    {
        var trimmed = path?.Trim();
        if (string.IsNullOrEmpty(trimmed) || trimmed.IndexOfAny(Path.GetInvalidPathChars()) >= 0)
        {
            return false;
        }

        // \\host\share, //host/share, \\?\..., \\.\..., and mixed-slash spellings of them.
        if (trimmed.Length >= 2 && trimmed[0] is '\\' or '/' && trimmed[1] is '\\' or '/')
        {
            return false;
        }

        if (!OperatingSystem.IsWindows())
        {
            return trimmed[0] == '/';
        }

        // X:\ or X:/ and no further colons (alternate data streams, or a second drive).
        return trimmed.Length >= 3 && char.IsAsciiLetter(trimmed[0]) && trimmed[1] == ':' && trimmed[2] is '\\' or '/' &&
               trimmed.IndexOf(':', 2) < 0;
    }

    /// <summary>
    /// Checks <paramref name="path"/> right before reading it: written as a local path, on a drive that isn't a network
    /// drive, and with no link of any kind (symbolic link, junction, mount point) along the way or at the end. Returns the
    /// full path.
    /// </summary>
    /// <exception cref="NotLocalPathException">It isn't local, or can't be shown to be.</exception>
    public static string EnsureLocal(string? path)
    {
        if (!IsLocal(path))
        {
            throw new NotLocalPathException();
        }

        var full = Path.GetFullPath(path!.Trim());
        if (!IsLocal(full) || (OperatingSystem.IsWindows() && IsNetworkDrive(full)))
        {
            throw new NotLocalPathException();
        }

        // Every part that exists, from the root down. A link of any kind (symbolic link, junction, mount point) is refused
        // without asking where it leads: resolving it would open its target, which may be on another machine. Each part's
        // attributes are read without following it, and only once every part above it is known to be a plain folder.
        var root = Path.GetPathRoot(full) ?? string.Empty;
        var current = root;
        foreach (var part in full[root.Length..].Split(Path.DirectorySeparatorChar, StringSplitOptions.RemoveEmptyEntries))
        {
            current = Path.Combine(current, part);
            var attributes = new FileInfo(current).Attributes;
            if ((int)attributes == -1)
            {
                break;
            }

            if (attributes.HasFlag(FileAttributes.ReparsePoint))
            {
                throw new NotLocalPathException(LinkProblem);
            }
        }

        return full;
    }

    private static bool IsNetworkDrive(string fullPath)
    {
        try
        {
            return new DriveInfo(Path.GetPathRoot(fullPath)!).DriveType is DriveType.Network or DriveType.NoRootDirectory or DriveType.Unknown;
        }
        catch (ArgumentException)
        {
            return true;
        }
    }
}

/// <summary>A path from the policy that SHIP won't read because it isn't (or can't be shown to be) on a local disk.</summary>
public sealed class NotLocalPathException : IOException
{
    public NotLocalPathException()
        : base("The path isn't on a local drive of this machine, so SHIP doesn't read it.")
    {
    }

    public NotLocalPathException(string message)
        : base(message)
    {
    }

    public NotLocalPathException(string message, Exception innerException)
        : base(message, innerException)
    {
    }
}
