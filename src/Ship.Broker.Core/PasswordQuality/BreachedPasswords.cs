using System.Security.Cryptography;
using System.Text;

namespace Ship.Broker.Core.PasswordQuality;

/// <summary>
/// Looks new passwords up among passwords from known data breaches (Have I Been Pwned), online with k-anonymity or in a
/// downloaded hash file, as <see cref="PasswordRulesPolicy.BreachCheck"/> says. The password and its full hash never leave
/// this class: online, only the first 5 characters of the SHA-1 hash are sent, and the answer is searched here. Neither is
/// logged or kept, and the hash is cleared from memory after each lookup.
/// </summary>
public sealed class BreachedPasswords(IPwnedPasswordsRange online) : IDisposable
{
    /// <summary>
    /// Lookups running at once, for everyone together: registration and recovery are anonymous, so a flood of attempts
    /// mustn't turn into a flood of requests to the service (or of reads from the file).
    /// </summary>
    public const int MaxConcurrentLookups = 8;

    private readonly SemaphoreSlim _slots = new(MaxConcurrentLookups, MaxConcurrentLookups);

    /// <summary>
    /// How many times <paramref name="password"/> was seen in breaches, or why the check couldn't be done. Waits at most
    /// <see cref="PasswordRulesPolicy.BreachTimeout"/> in all (for a free slot and the answer).
    /// </summary>
    public async Task<BreachLookup> LookupAsync(string password, PasswordRulesPolicy rules, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(password);
        ArgumentNullException.ThrowIfNull(rules);
        if (rules.BreachCheck == BreachCheckMode.Off)
        {
            return new BreachLookup(0, null);
        }

        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeout.CancelAfter(rules.BreachTimeout);
        try
        {
            await _slots.WaitAsync(timeout.Token);
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            return new BreachLookup(null, "too many checks were already running");
        }

        var hash = new char[PwnedPasswordsFile.HashLength];
        var releaseSlot = true;
        try
        {
            Sha1Hex(password, hash);
            long count;
            if (rules.BreachCheck == BreachCheckMode.Online)
            {
                count = FindInRange(await online.GetRangeAsync(new string(hash, 0, PwnedPasswordsFile.PrefixLength), timeout.Token), hash.AsSpan(PwnedPasswordsFile.PrefixLength));
            }
            else
            {
                // File reads can't be cancelled, so the caller stops waiting at the timeout while the search finishes on its own
                // copy of the hash; that copy and the slot are given back only when it does, so a hung share can't overrun the cap.
                var owned = (char[])hash.Clone();
                var search = Task.Run(() => PwnedPasswordsFile.Find(rules.OfflineFile ?? string.Empty, owned), CancellationToken.None);
                try
                {
                    count = await search.WaitAsync(timeout.Token);
                }
                finally
                {
                    if (search.IsCompleted)
                    {
                        Array.Clear(owned);
                    }
                    else
                    {
                        releaseSlot = false;
                        _ = search.ContinueWith(finished => FinishLate(finished, owned), CancellationToken.None, TaskContinuationOptions.None, TaskScheduler.Default);
                    }
                }
            }

            return new BreachLookup(count, null);
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            return new BreachLookup(null, $"no answer within {rules.BreachTimeout.TotalSeconds:0.#} seconds");
        }
        catch (Exception ex) when (ex is HttpRequestException or IOException or InvalidDataException or UnauthorizedAccessException or ArgumentException)
        {
            return new BreachLookup(null, Describe(ex, rules.BreachCheck));
        }
        finally
        {
            Array.Clear(hash);
            if (releaseSlot)
            {
                _slots.Release();
            }
        }
    }

    public void Dispose() => _slots.Dispose();

    // Exception messages can name the range file, whose name is the start of the password's hash, so only fixed text is kept.
    private static string Describe(Exception exception, BreachCheckMode mode) => exception switch
    {
        HttpRequestException { StatusCode: { } status } => $"Have I Been Pwned answered {(int)status}",
        HttpRequestException http => $"Have I Been Pwned couldn't be reached ({http.HttpRequestError})",
        InvalidDataException invalid => invalid.Message,
        IOException when mode == BreachCheckMode.Online => "the connection to Have I Been Pwned broke off",
        Settings.NotLocalPathException => "the hash file isn't a plain file on a local drive of this server (no network paths and no links), so SHIP doesn't read it",
        FileNotFoundException or DirectoryNotFoundException => "the hash file, or the range file this password needs, doesn't exist",
        UnauthorizedAccessException => "the broker isn't allowed to read the hash file",
        IOException => "the hash file couldn't be read (it may be in use)",
        _ => "the hash file setting can't be used",
    };

    private void FinishLate(Task finished, char[] owned)
    {
        _ = finished.Exception;
        Array.Clear(owned);
        try
        {
            _slots.Release();
        }
        catch (ObjectDisposedException)
        {
        }
    }

    /// <summary>The count on the line for <paramref name="suffix"/> in a range answer; 0 when there's none (padding lines have 0 too).</summary>
    /// <exception cref="InvalidDataException">The answer isn't a list of <c>SUFFIX:COUNT</c> lines.</exception>
    internal static long FindInRange(string range, ReadOnlySpan<char> suffix)
    {
        foreach (var line in range.AsSpan().EnumerateLines())
        {
            var trimmed = line.Trim();
            if (trimmed.IsEmpty)
            {
                continue;
            }

            var colon = trimmed.IndexOf(':');
            if (colon != suffix.Length ||
                !long.TryParse(trimmed[(colon + 1)..], System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out var count))
            {
                throw new InvalidDataException("Have I Been Pwned's answer wasn't a list of hashes and counts.");
            }

            if (trimmed[..colon].Equals(suffix, StringComparison.OrdinalIgnoreCase))
            {
                return count;
            }
        }

        return 0;
    }

#pragma warning disable CA5350 // Have I Been Pwned's range API and files are SHA-1; the hash is only used to look the password up, never stored.
    private static void Sha1Hex(string password, Span<char> hex)
    {
        var bytes = Encoding.UTF8.GetBytes(password);
        Span<byte> digest = stackalloc byte[SHA1.HashSizeInBytes];
        try
        {
            SHA1.HashData(bytes, digest);
            Convert.TryToHexString(digest, hex, out _);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(bytes);
            CryptographicOperations.ZeroMemory(digest);
        }
    }
#pragma warning restore CA5350
}

/// <summary>What <see cref="BreachedPasswords.LookupAsync"/> found: how often the password was seen, or why it couldn't tell.</summary>
public readonly record struct BreachLookup(long? Count, string? Failure);
