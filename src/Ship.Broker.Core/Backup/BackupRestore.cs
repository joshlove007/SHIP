using System.Globalization;
using System.Security.Cryptography;
using System.Text;

namespace Ship.Broker.Core.Backup;

/// <summary>
/// <c>ship-broker restore &lt;backup&gt; &lt;private key&gt;</c>: puts an encrypted backup back into the data folder, with the
/// broker stopped. Restoring is only here, on the broker's computer: the private key never goes near the portal. What's there
/// now is copied aside first.
/// </summary>
public static class BackupRestore
{
    /// <summary>Held by a running broker, so a restore doesn't change files under it.</summary>
    public const string RunningLockName = "running.lock";

    /// <exception cref="IOException">Someone else holds it.</exception>
    public static FileStream Lock(string dataFolder)
    {
        // Share.None is a lock other processes see (flock on Linux, in another container on the same volume too).
        var options = new FileStreamOptions { Mode = FileMode.OpenOrCreate, Access = FileAccess.ReadWrite, Share = FileShare.None };
        if (OperatingSystem.IsWindows())
        {
            options.Options = FileOptions.DeleteOnClose;
        }
        else
        {
            options.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
        }

        return new FileStream(Path.Combine(dataFolder, RunningLockName), options);
    }

    /// <param name="confirm">Null to restore without asking.</param>
    /// <param name="passphrase">Asked for when the private key is encrypted.</param>
    public static int Run(BackupFolder target, string backupPath, string keyPath, TextWriter output, TextWriter error, Func<string?>? confirm, Func<string?> passphrase)
    {
        ArgumentNullException.ThrowIfNull(target);
        ArgumentNullException.ThrowIfNull(output);
        ArgumentNullException.ThrowIfNull(error);
        ArgumentNullException.ThrowIfNull(passphrase);
        try
        {
            FileStream running;
            try
            {
                running = Lock(target.Folder);
            }
            catch (IOException)
            {
                error.WriteLine("The broker is running on this folder. Stop it first, then restore.");
                return 1;
            }

            using (running)
            {
                return Restore(target, backupPath, keyPath, output, error, confirm, passphrase);
            }
        }
        catch (Exception ex) when (ex is InvalidOperationException or IOException or UnauthorizedAccessException or CryptographicException or ArgumentException)
        {
            error.WriteLine($"Nothing was restored: {ex.Message}");
            return 2;
        }
    }

    private static int Restore(BackupFolder target, string backupPath, string keyPath, TextWriter output, TextWriter error, Func<string?>? confirm, Func<string?> passphrase)
    {
        using var key = RSA.Create();
        var pem = File.ReadAllText(keyPath);
        if (pem.Contains("ENCRYPTED", StringComparison.Ordinal))
        {
            key.ImportFromEncryptedPem(pem, passphrase() ?? string.Empty);
        }
        else
        {
            key.ImportFromPem(pem);
        }

        if (new FileInfo(backupPath).Length > BackupArchive.MaxBytes + 4096)
        {
            error.WriteLine("That file is too large to be a SHIP backup.");
            return 1;
        }

        var backup = BackupArchive.Read(File.ReadAllBytes(backupPath), key);
        if (backup.Platform != target.Platform)
        {
            error.WriteLine($"This backup is from a {backup.Platform} broker, and only that kind can restore it. Nothing was restored.");
            return 1;
        }

        var restored = new Dictionary<string, byte[]>(StringComparer.Ordinal);
        foreach (var entry in backup.Entries)
        {
            if (target.PathOf(entry.Name) is null || !restored.TryAdd(entry.Name, entry.Content))
            {
                error.WriteLine($"The backup holds a file this broker doesn't restore ({entry.Name}), so nothing was restored. Was it made by a newer version of SHIP?");
                return 1;
            }
        }

        output.WriteLine(string.Create(CultureInfo.InvariantCulture, $"Backup of {backup.Host}, made {backup.Created.UtcDateTime:yyyy-MM-dd HH:mm} UTC, {restored.Count} files:"));
        foreach (var name in restored.Keys.Order(StringComparer.Ordinal))
        {
            output.WriteLine("  " + name);
        }

        if (confirm is not null)
        {
            output.Write("These replace what's in " + target.Folder + " now. Type yes to restore: ");
            if (!string.Equals(confirm()?.Trim(), "yes", StringComparison.OrdinalIgnoreCase))
            {
                output.WriteLine("Nothing was changed.");
                return 1;
            }
        }

        // Copied as they are on disk, still sealed.
        var aside = Path.Combine(target.Folder, "before-restore-" + DateTime.UtcNow.ToString("yyyyMMdd-HHmmss", CultureInfo.InvariantCulture));
        var current = target.Names();
        output.WriteLine($"Copying what's there now to {aside} first.");
        foreach (var name in current)
        {
            target.Write(Path.Combine(aside, name), File.ReadAllBytes(target.PathOf(name)!));
        }

        // Like an import, a restore keeps whichever "Confirm it's you" settings are stronger.
        RestoredPolicyResult? policy = null;
        var policyPath = target.PathOf(BackupFolder.PolicyName)!;
        if (restored.TryGetValue(BackupFolder.PolicyName, out var restoredPolicy) && File.Exists(policyPath))
        {
            policy = RestoredPolicy.KeepStronger(restoredPolicy, File.ReadAllBytes(policyPath));
            restored[BackupFolder.PolicyName] = policy.Content;
        }

        // Files made since the backup are kept, unless the keys they're sealed with are about to change.
        bool Changes(string name) => restored.TryGetValue(name, out var content) && !IsAlready(target, name, target.PathOf(name)!, content);
        var masterChanges = Changes("master.key");
        var authenticatorKeyChanges = Changes("authenticator-key.bin");
        var pepperChanges = Changes("answer-pepper.bin");

        // Everything sealed with a Linux broker's master key needs it; authenticators and answers also need a key of their own.
        bool Unreadable(string name) => name.EndsWith(".bin", StringComparison.Ordinal) &&
            (masterChanges ||
             (authenticatorKeyChanges && name.StartsWith("authenticators/", StringComparison.Ordinal)) ||
             (pepperChanges && name.StartsWith("responses/", StringComparison.Ordinal)));
        var written = new List<string>();
        var policyKept = false;
        try
        {
            // Only once everything else is safely aside.
            target.BeforeRestore(restored, aside, output);

            // A policy kept outside the data folder may be mounted read-only: then it's left to the admin.
            foreach (var (name, content) in restored)
            {
                var path = target.PathOf(name)!;
                try
                {
                    if (!IsAlready(target, name, path, content))
                    {
                        written.Add(name);
                        target.Write(path, target.Seal(name, content));
                    }
                }
                catch (Exception ex) when (name == BackupFolder.PolicyName && ex is IOException or UnauthorizedAccessException)
                {
                    written.Remove(name);
                    policyKept = true;
                    var copy = Path.Combine(target.Folder, "policy.restored.json");
                    target.Write(copy, content);
                    error.WriteLine($"{path} can't be written ({ex.Message}). The backup's policy is in {copy}; put it in place yourself.");
                }
            }

            foreach (var name in current.Where(name => !restored.ContainsKey(name) && Unreadable(name)))
            {
                written.Add(name);
                File.Delete(target.PathOf(name)!);
                output.WriteLine($"Removed {name}: it was made since the backup and can't be read with the backup's keys.");
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or CryptographicException)
        {
            error.WriteLine($"The restore stopped partway: {ex.Message}");
            PutBack(target, aside, current, written, error);
            error.WriteLine($"What was there before is in {aside}.");
            return 2;
        }

        if (current.Count > 0)
        {
            output.WriteLine($"What was there before is in {aside}; delete it once you're happy.");
        }

        foreach (var line in policy?.Notes() ?? [])
        {
            output.WriteLine(line);
        }

        output.WriteLine("Restored. Delete the private key file from this computer now, then start the broker.");
        output.WriteLine("The portal pairing isn't in a backup: on a new computer, run ship-broker enroll with a token from the portal.");
        return policyKept ? 3 : 0;
    }

    // Undoes what was written or removed, as far as it can: a full disk may stop this too, and then the copies are still there.
    private static void PutBack(BackupFolder target, string aside, IReadOnlyList<string> before, List<string> written, TextWriter error)
    {
        var failed = false;
        foreach (var name in written)
        {
            try
            {
                if (before.Contains(name, StringComparer.Ordinal))
                {
                    target.Write(target.PathOf(name)!, File.ReadAllBytes(Path.Combine(aside, name)));
                }
                else
                {
                    File.Delete(target.PathOf(name)!);
                }
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                failed = true;
                error.WriteLine($"{name} couldn't be put back: {ex.Message}");
            }
        }

        try
        {
            target.UndoBeforeRestore(aside);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            failed = true;
            error.WriteLine($"Something that was moved aside couldn't be put back: {ex.Message}");
        }

        error.WriteLine(failed ? "Not everything could be put back: copy the rest yourself before starting the broker." : "Nothing from the backup is in place: what was there before has been put back.");
    }

    private static bool IsAlready(BackupFolder target, string name, string path, byte[] content)
    {
        try
        {
            return File.Exists(path) && target.Open(name, File.ReadAllBytes(path)).AsSpan().SequenceEqual(content);
        }
        catch (CryptographicException)
        {
            // Sealed on another computer: written again.
            return false;
        }
    }

    /// <summary>Reads a passphrase without showing it.</summary>
    public static string? ReadPassphrase()
    {
        Console.Error.Write("Passphrase of the private key: ");
        if (Console.IsInputRedirected)
        {
            return Console.ReadLine();
        }

        var text = new StringBuilder();
        while (Console.ReadKey(intercept: true) is var pressed && pressed.Key != ConsoleKey.Enter)
        {
            if (pressed.Key == ConsoleKey.Backspace)
            {
                text.Length = Math.Max(0, text.Length - 1);
            }
            else if (!char.IsControl(pressed.KeyChar))
            {
                text.Append(pressed.KeyChar);
            }
        }

        Console.Error.WriteLine();
        return text.ToString();
    }
}
