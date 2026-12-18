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
        try
        {
            Sha1Hex(password, hash);
            var count = rules.BreachCheck == BreachCheckMode.Online
                ? FindInRange(await online.GetRangeAsync(new string(hash, 0, PwnedPasswordsFile.PrefixLength), timeout.Token), hash.AsSpan(PwnedPasswordsFile.PrefixLength))
                : await Task.Run(() => PwnedPasswordsFile.Find(rules.OfflineFile ?? string.Empty, hash), timeout.Token);
            return new BreachLookup(count, null);
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            return new BreachLookup(null, $"no answer within {rules.BreachTimeout.TotalSeconds:0.#} seconds");
        }
        catch (Exception ex) when (ex is HttpRequestException or IOException or InvalidDataException or UnauthorizedAccessException or ArgumentException)
        {
            return new BreachLookup(null, ex.Message);
        }
        finally
        {
            Array.Clear(hash);
            _slots.Release();
        }
    }

    public void Dispose() => _slots.Dispose();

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
