using System.Security.Cryptography;
using Ship.Broker.Core.Mail;

namespace Ship.Broker.Core;

/// <summary>
/// Replaces a small file in one step: the content goes to a staging file of its own, unique to this save (so two saves of
/// the same file at once never share one and publish each other's content), which then takes the file's place. A failed
/// save leaves no staging file behind.
/// </summary>
public static class StagedFile
{
    /// <param name="create">Creates the new staging file (for example with its final permissions already set).</param>
    /// <param name="secure">Runs on the file once it's in place (for example to apply its permissions again).</param>
    public static void Write(string path, byte[] content, Func<string, Stream>? create = null, Action<string>? secure = null)
    {
        ArgumentException.ThrowIfNullOrEmpty(path);
        ArgumentNullException.ThrowIfNull(content);
        var staging = $"{path}.{Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(8))}.tmp";
        try
        {
            using (var stream = create?.Invoke(staging) ?? new FileStream(staging, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            {
                stream.Write(content);
            }

            FileReplacement.Replace(staging, path);
        }
        catch
        {
            try
            {
                File.Delete(staging);
            }
            catch (Exception cleanup) when (cleanup is IOException or UnauthorizedAccessException)
            {
                // The save already failed; that's what gets reported.
            }

            throw;
        }

        secure?.Invoke(path);
    }
}