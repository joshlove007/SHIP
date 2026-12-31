using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using Ship.Broker.Core.Backup;
using Ship.Broker.Linux.Storage;

namespace Ship.Broker.Linux;

/// <summary>
/// <c>ship-broker restore &lt;backup&gt; &lt;private key&gt;</c>: puts an encrypted backup back into the data folder, with the
/// broker stopped. Restoring is only here, on the broker's computer: the private key never goes near the portal. What's there
/// now is copied aside first.
/// </summary>
internal static class RestoreCommand
{
    /// <summary>Held by a running broker, so a restore doesn't change files under it.</summary>
    public const string RunningLockName = "running.lock";

    /// <exception cref="IOException">Someone else holds it.</exception>
    public static FileStream Lock(BrokerFolder folder)
    {
        // Share.None is a lock other processes see (flock on Linux), in another container on the same volume too.
        var options = new FileStreamOptions { Mode = FileMode.OpenOrCreate, Access = FileAccess.ReadWrite, Share = FileShare.None };
        if (!OperatingSystem.IsWindows())
        {
            options.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
        }

        return new FileStream(folder.In(RunningLockName), options);
    }

    /// <param name="confirm">Null to restore without asking.</param>
    /// <param name="passphrase">Asked for when the private key is encrypted.</param>
    public static int Run(BrokerFolder folder, string backupPath, string keyPath, TextWriter output, TextWriter error, Func<string?>? confirm, Func<string?> passphrase)
    {
        try
        {
            folder.Ensure();
            FileStream running;
            try
            {
                running = Lock(folder);
            }
            catch (IOException)
            {
                error.WriteLine("The broker is running on this folder. Stop it first, then restore.");
                return 1;
            }

            using (running)
            {
                return Restore(folder, backupPath, keyPath, output, error, confirm, passphrase);
            }
        }
        catch (Exception ex) when (ex is InvalidOperationException or IOException or UnauthorizedAccessException or CryptographicException or ArgumentException)
        {
            error.WriteLine($"Nothing was restored: {ex.Message}");
            return 2;
        }
    }

    private static int Restore(BrokerFolder folder, string backupPath, string keyPath, TextWriter output, TextWriter error, Func<string?>? confirm, Func<string?> passphrase)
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
        var source = new LinuxBackupSource(folder);
        var targets = new Dictionary<string, (string Path, byte[] Content)>(StringComparer.Ordinal);
        foreach (var entry in backup.Entries)
        {
            if (source.PathOf(entry.Name) is not { } path || !targets.TryAdd(entry.Name, (path, entry.Content)))
            {
                error.WriteLine($"The backup holds a file this broker doesn't restore ({entry.Name}), so nothing was restored. Was it made by a Linux broker of this version or older?");
                return 1;
            }
        }

        output.WriteLine(string.Create(CultureInfo.InvariantCulture, $"Backup of {backup.Host}, made {backup.Created.UtcDateTime:yyyy-MM-dd HH:mm} UTC, {targets.Count} files:"));
        foreach (var name in targets.Keys.Order(StringComparer.Ordinal))
        {
            output.WriteLine("  " + name);
        }

        if (confirm is not null)
        {
            output.Write("These replace what's in " + folder.Path + " now. Type yes to restore: ");
            if (!string.Equals(confirm()?.Trim(), "yes", StringComparison.OrdinalIgnoreCase))
            {
                output.WriteLine("Nothing was changed.");
                return 1;
            }
        }

        var aside = folder.In("before-restore-" + DateTime.UtcNow.ToString("yyyyMMdd-HHmmss", CultureInfo.InvariantCulture));
        var current = source.Collect();
        output.WriteLine($"Copying what's there now to {aside} first.");

        // The signing keys aren't in a backup and are sealed with the master key here. Under another master key they can't be
        // read, so they're moved aside and the broker makes new ones.
        var signingKeysMoved = targets.TryGetValue("master.key", out var master) && File.Exists(master.Path) && !IsAlready(master.Path, master.Content);

        foreach (var entry in current)
        {
            Write(Path.Combine(aside, entry.Name), entry.Content);
        }

        // Like an import, a restore keeps whichever "Confirm it's you" settings are stronger.
        RestoredPolicyResult? policy = null;
        if (targets.TryGetValue("policy.json", out var restoredPolicy) && File.Exists(restoredPolicy.Path))
        {
            policy = RestoredPolicy.KeepStronger(restoredPolicy.Content, File.ReadAllBytes(restoredPolicy.Path));
            targets["policy.json"] = (restoredPolicy.Path, policy.Content);
        }

        // Files made since the backup are kept, unless the keys they're sealed with are about to change.
        bool Changes(string name) => targets.TryGetValue(name, out var key) && !IsAlready(key.Path, key.Content);
        var masterChanges = Changes("master.key");
        var authenticatorKeyChanges = Changes("authenticator-key.bin");
        var pepperChanges = Changes("answer-pepper.bin");

        // Everything sealed here needs the master key; authenticators and answers also need a key of their own.
        bool Unreadable(string name) => IsSealed(name) &&
            (masterChanges ||
             (authenticatorKeyChanges && name.StartsWith("authenticators/", StringComparison.Ordinal)) ||
             (pepperChanges && name.StartsWith("responses/", StringComparison.Ordinal)));
        var written = new List<string>();
        var policyKept = false;
        try
        {
            // Only once everything else is safely aside.
            if (signingKeysMoved)
            {
                MoveSigningKeys(folder, aside, output);
            }

            // A policy kept outside the data folder may be mounted read-only: then it's left to the admin.
            foreach (var (name, (path, content)) in targets)
            {
                try
                {
                    if (!IsAlready(path, content))
                    {
                        written.Add(name);
                        Write(path, content);
                    }
                }
                catch (Exception ex) when (name == "policy.json" && ex is IOException or UnauthorizedAccessException)
                {
                    written.Remove(name);
                    policyKept = true;
                    var copy = folder.In("policy.restored.json");
                    Write(copy, content);
                    error.WriteLine($"{path} can't be written ({ex.Message}). The backup's policy is in {copy}; put it in place yourself.");
                }
            }

            foreach (var entry in current.Where(entry => !targets.ContainsKey(entry.Name) && Unreadable(entry.Name)))
            {
                written.Add(entry.Name);
                File.Delete(source.PathOf(entry.Name)!);
                output.WriteLine($"Removed {entry.Name}: it was made since the backup and can't be read with the backup's keys.");
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            error.WriteLine($"The restore stopped partway: {ex.Message}");
            PutBack(folder, source, current, written, signingKeysMoved ? aside : null, error);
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

    private static bool IsSealed(string name) => name.EndsWith(".bin", StringComparison.Ordinal);

    private static bool IsAlready(string path, byte[] content) => File.Exists(path) && File.ReadAllBytes(path).AsSpan().SequenceEqual(content);

    // Undoes what was written or removed, as far as it can: a full disk may stop this too, and then the copies are still there.
    private static void PutBack(BrokerFolder folder, LinuxBackupSource source, IReadOnlyList<BackupEntry> current, List<string> written, string? signingKeys, TextWriter error)
    {
        var before = current.ToDictionary(entry => entry.Name, entry => entry.Content, StringComparer.Ordinal);
        var failed = false;
        foreach (var name in written)
        {
            try
            {
                if (before.TryGetValue(name, out var content))
                {
                    Write(source.PathOf(name)!, content);
                }
                else
                {
                    File.Delete(source.PathOf(name)!);
                }
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                failed = true;
                error.WriteLine($"{name} couldn't be put back: {ex.Message}");
            }
        }

        if (signingKeys is not null)
        {
            try
            {
                if (Directory.Exists(Path.Combine(signingKeys, "oidc")))
                {
                    Directory.Move(Path.Combine(signingKeys, "oidc"), folder.In("oidc"));
                }

                if (File.Exists(Path.Combine(signingKeys, "oidc-keys.json")))
                {
                    File.Move(Path.Combine(signingKeys, "oidc-keys.json"), folder.In("oidc-keys.json"));
                }
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                failed = true;
                error.WriteLine($"The signing keys couldn't be put back: {ex.Message}");
            }
        }

        error.WriteLine(failed ? "Not everything could be put back: copy the rest yourself before starting the broker." : "Nothing from the backup is in place: what was there before has been put back.");
    }

    private static void MoveSigningKeys(BrokerFolder folder, string aside, TextWriter output)
    {
        var moved = false;
        PrivateFiles.CreateFolder(aside);
        if (Directory.Exists(folder.In("oidc")))
        {
            Directory.Move(folder.In("oidc"), Path.Combine(aside, "oidc"));
            moved = true;
        }

        if (File.Exists(folder.In("oidc-keys.json")))
        {
            File.Move(folder.In("oidc-keys.json"), Path.Combine(aside, "oidc-keys.json"));
            moved = true;
        }

        if (moved)
        {
            output.WriteLine("The \"Sign in with SHIP\" signing keys here don't go with the backup's master key, so they were moved aside. New ones are made; apps that pin the key need the new one.");
        }
    }

    private static void Write(string path, byte[] content)
    {
        var parent = Path.GetDirectoryName(path)!;
        if (!Directory.Exists(parent))
        {
            PrivateFiles.CreateFolder(parent);
        }

        PrivateFiles.Replace(path, content);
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
