namespace Ship.Broker.Core;

/// <summary>
/// A lock shared by every process on this machine: a lock file of its own, held open exclusively. Used where two processes
/// (the service and a command, or two brokers on the same folder) must not change the same file at once.
/// </summary>
internal static class FileLock
{
    /// <summary>Holds <paramref name="path"/> open exclusively; waits up to <paramref name="timeout"/> for another process to let go.</summary>
    /// <exception cref="IOException">Another process still holds it after <paramref name="timeout"/>, or it can't be created.</exception>
    /// <exception cref="UnauthorizedAccessException">It can't be created or opened here.</exception>
    public static FileStream Acquire(string path, TimeSpan timeout)
    {
        var deadline = Environment.TickCount64 + (long)timeout.TotalMilliseconds;
        while (true)
        {
            try
            {
                // On Windows the lock file goes away with its last handle; elsewhere it stays (removing it there could let a
                // third process lock a new file while the second still holds the old one).
                return OperatingSystem.IsWindows()
                    ? new FileStream(path, FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None, 1, FileOptions.DeleteOnClose)
                    : new FileStream(path, new FileStreamOptions
                    {
                        Mode = FileMode.OpenOrCreate,
                        Access = FileAccess.ReadWrite,
                        Share = FileShare.None,
                        UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite,
                    });
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException && Environment.TickCount64 < deadline)
            {
                // Held by another process (or, on Windows, being removed as it lets go).
                Thread.Sleep(25);
            }
        }
    }
}
