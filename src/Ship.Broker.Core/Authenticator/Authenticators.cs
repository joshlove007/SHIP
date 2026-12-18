using System.Security.Cryptography;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace Ship.Broker.Core.Authenticator;

/// <summary>
/// Reading, creating, saving and checking authenticators, in the store and format the policy names. Shared by My profile,
/// sign-in, password recovery and the admin console. Secrets and codes never leave this class except as a new secret
/// being set up. Changes to one account's authenticator are made one at a time (each starting from what's stored then), so
/// two recovery codes used at once, or a code used while new ones are made, can't undo each other.
/// </summary>
public sealed partial class Authenticators(
    IEnumerable<IAuthenticatorStore> stores,
    IOptionsMonitor<AuthenticatorPolicy> policy,
    IAuthenticatorKey key,
    IAuthenticatorDirectory directory,
    AuthenticatorReplay replay,
    TimeProvider timeProvider,
    ILogger<Authenticators> logger) : IDisposable
{
    public const int SecretLength = 20;
    private const int LockStripes = 64;

    private readonly SemaphoreSlim[] _locks = [.. Enumerable.Range(0, LockStripes).Select(_ => new SemaphoreSlim(1, 1))];

    /// <summary>The policy as it is now; changes saved in Settings apply on the next request.</summary>
    public AuthenticatorPolicy Policy => policy.CurrentValue;

    /// <summary><see cref="Policy"/>, or null while the section can't be used, for features that only show it as an extra.</summary>
    public AuthenticatorPolicy? PolicyOrNull => policy.CurrentOrNull();

    public IAuthenticatorStore Store
    {
        get
        {
            var storage = Policy.Storage;
            return stores.LastOrDefault(store => store.Storage == storage)
                ?? throw new InvalidOperationException($"{AuthenticatorPolicy.SectionName}:Storage {storage} isn't available on this broker.");
        }
    }

    public static byte[] NewSecret() => RandomNumberGenerator.GetBytes(SecretLength);

    /// <summary>
    /// The account's authenticator. A value that can't be used (damaged, an unknown format, a key that doesn't fit) comes back
    /// as <see cref="AuthenticatorRead.Damaged"/> and is logged; a store that can't be reached throws.
    /// </summary>
    public async Task<AuthenticatorRead> ReadAsync(DirectoryAccount account, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(account);
        var value = await Store.ReadAsync(account, cancellationToken);
        if (string.IsNullOrEmpty(value))
        {
            return AuthenticatorRead.None;
        }

        try
        {
            var record = ShipOtpFormat.IsShipFormat(value) ? ShipOtpFormat.Read(value, account.Sid, key.Value.Span) : PwmOtpFormat.Read(value);
            if (record is not null)
            {
                return new AuthenticatorRead(record, false);
            }

            LogUnreadable(logger, account.SamAccountName, "it isn't in a format SHIP knows (PWM may have encrypted it with its own key)");
        }
        catch (Exception ex) when (ex is FormatException or CryptographicException or ArgumentException)
        {
            LogUnreadable(logger, account.SamAccountName, ex is CryptographicException
                ? "it doesn't decrypt with this broker's authenticator key (lost or replaced key, or copied from another account)"
                : ex.Message.TrimEnd('.'));
        }

        return AuthenticatorRead.Damaged;
    }

    /// <summary>
    /// Whether the account could change its stored authenticator without SHIP: with
    /// <see cref="AuthenticatorStorage.DirectoryAttribute"/>, when Active Directory lets it write the attribute itself, so
    /// anyone with its password could have replaced or cleared it. Its authenticator can't be trusted then, for signing in or
    /// for recovery. Logged, with <paramref name="consequence"/>, when true; a failed check throws.
    /// </summary>
    public async Task<bool> UserCanChangeItAsync(DirectoryAccount account, string consequence, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(account);
        var current = Policy;
        if (current.Storage != AuthenticatorStorage.DirectoryAttribute)
        {
            return false;
        }

        var attribute = current.ValidAttribute
            ?? throw new InvalidOperationException($"{AuthenticatorPolicy.SectionName}:Attribute in {BrokerPolicy.FileName} isn't a valid attribute name.");
        if (!await directory.CanWriteOwnAuthenticatorAsync(account, attribute, cancellationToken))
        {
            return false;
        }

        LogUserCanWrite(logger, account.SamAccountName, attribute, consequence);
        return true;
    }

    /// <summary>Like <see cref="ReadAsync"/>, for checks that don't need the secret: it is wiped before this returns.</summary>
    public async Task<AuthenticatorRead> ReadWithoutSecretAsync(DirectoryAccount account, CancellationToken cancellationToken)
    {
        var read = await ReadAsync(account, cancellationToken);
        read.Wipe();
        return read;
    }

    /// <summary>A new authenticator for <paramref name="secret"/> with fresh recovery codes, in the format the policy writes.</summary>
    public (AuthenticatorRecord Record, IReadOnlyList<string> Codes) Create(DirectoryAccount account, byte[] secret) =>
        WithCodes(account, [.. secret], timeProvider.GetUtcNow(), null);

    /// <summary>The same authenticator with new recovery codes (the old ones stop working).</summary>
    private (AuthenticatorRecord Record, IReadOnlyList<string> Codes) WithNewCodes(DirectoryAccount account, AuthenticatorRecord record)
    {
        ArgumentNullException.ThrowIfNull(record);
        return WithCodes(account, record.Secret, record.CreatedAt ?? timeProvider.GetUtcNow(), record.PwmIdentifier);
    }

    /// <summary>Stores <paramref name="record"/> (replacing what's there) in its own format, as <paramref name="actingAs"/> where the store has rights.</summary>
    public async Task<AuthenticatorWriteOutcome> SaveAsync(DirectoryAccount account, AuthenticatorRecord record, DirectoryAccount actingAs, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(account);
        ArgumentNullException.ThrowIfNull(record);
        using (await LockAsync(account, cancellationToken))
        {
            return await WriteAsync(account, record, actingAs, cancellationToken);
        }
    }

    /// <summary>
    /// What's stored for the account now, as a hash of the stored value (null when nothing is), to tell later whether it
    /// changed. A store that can't be reached throws.
    /// </summary>
    public async Task<string?> FingerprintAsync(DirectoryAccount account, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(account);
        return Fingerprint(await Store.ReadAsync(account, cancellationToken));
    }

    /// <summary>
    /// Stores <paramref name="record"/> only if what's stored is still what <paramref name="expected"/> says
    /// (<see cref="FingerprintAsync"/>; null: nothing, so this only creates one). Null when something else was saved (or
    /// removed) meanwhile, and nothing was written.
    /// </summary>
    public async Task<AuthenticatorWriteOutcome?> SaveIfUnchangedAsync(
        DirectoryAccount account, AuthenticatorRecord record, DirectoryAccount actingAs, string? expected, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(account);
        ArgumentNullException.ThrowIfNull(record);
        using (await LockAsync(account, cancellationToken))
        {
            if (!string.Equals(Fingerprint(await Store.ReadAsync(account, cancellationToken)), expected, StringComparison.Ordinal))
            {
                return null;
            }

            return await WriteAsync(account, record, actingAs, cancellationToken);
        }
    }

    public async Task<AuthenticatorWriteOutcome> ClearAsync(DirectoryAccount account, DirectoryAccount actingAs, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(account);
        using (await LockAsync(account, cancellationToken))
        {
            return await Store.WriteAsync(account, null, actingAs, cancellationToken);
        }
    }

    /// <summary>
    /// Replaces the account's recovery codes, starting from what's stored now. Null when it has no usable authenticator;
    /// otherwise how the write went, and the new codes to show once.
    /// </summary>
    public async Task<(AuthenticatorWriteOutcome Outcome, IReadOnlyList<string> Codes)?> ReplaceRecoveryCodesAsync(DirectoryAccount account, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(account);
        using (await LockAsync(account, cancellationToken))
        {
            if ((await ReadAsync(account, cancellationToken)).Record is not { } current)
            {
                return null;
            }

            try
            {
                var (record, codes) = WithNewCodes(account, current);
                return (await WriteAsync(account, record, account, cancellationToken), codes);
            }
            finally
            {
                // The new record shares the secret with the one read.
                current.Wipe();
            }
        }
    }

    /// <summary>
    /// Whether <paramref name="typed"/> is a current code for <paramref name="secret"/> that hasn't been used yet; if so it is
    /// used up now. For a secret being set up as well as a stored one.
    /// </summary>
    public AuthenticatorCheck CheckCode(DirectoryAccount account, ReadOnlySpan<byte> secret, string? typed)
    {
        ArgumentNullException.ThrowIfNull(account);
        if (Totp.Match(secret, Totp.Normalize(typed), timeProvider.GetUtcNow()) is not { } step)
        {
            return AuthenticatorCheck.Wrong;
        }

        return replay.TryUse(account.Sid, step) ? AuthenticatorCheck.Code : AuthenticatorCheck.Replayed;
    }

    /// <summary>
    /// Checks what someone typed for the account's authenticator: a current code (each works once) or, when
    /// <paramref name="allowRecoveryCodes"/>, an unused recovery code, which is marked used in the store before it counts.
    /// The recovery code is looked up again in what's stored at that moment, one change at a time per account, so it
    /// works once even when requests race.
    /// </summary>
    public async Task<AuthenticatorCheck> CheckAsync(
        DirectoryAccount account, AuthenticatorRecord record, string? typed, bool allowRecoveryCodes, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(account);
        ArgumentNullException.ThrowIfNull(record);
        if (Totp.Normalize(typed) is not null)
        {
            return CheckCode(account, record.Secret, typed);
        }

        if (!allowRecoveryCodes || RecoveryCodeText.Normalize(typed) is not { } normalized)
        {
            return AuthenticatorCheck.Wrong;
        }

        using (await LockAsync(account, cancellationToken))
        {
            var stored = await ReadAsync(account, cancellationToken);
            try
            {
                if (stored.Record is not { } current || FindRecoveryCode(account, current, typed!, normalized) is not { } index)
                {
                    return AuthenticatorCheck.Wrong;
                }

                var codes = current.RecoveryCodes.Select((code, position) => position == index ? code with { Used = true } : code).ToList();
                return await WriteAsync(account, current with { RecoveryCodes = codes }, account, cancellationToken) == AuthenticatorWriteOutcome.Written
                    ? AuthenticatorCheck.RecoveryCode
                    : AuthenticatorCheck.NotSaved;
            }
            finally
            {
                stored.Wipe();
            }
        }
    }

    public void Dispose()
    {
        foreach (var gate in _locks)
        {
            gate.Dispose();
        }
    }

    private static string? Fingerprint(string? value) =>
        string.IsNullOrEmpty(value) ? null : Convert.ToHexString(SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(value)));

    private Task<AuthenticatorWriteOutcome> WriteAsync(DirectoryAccount account, AuthenticatorRecord record, DirectoryAccount actingAs, CancellationToken cancellationToken)
    {
        var value = record.Format == OtpFormat.Pwm
            ? PwmOtpFormat.Write(record, account.UserPrincipalName, timeProvider.GetUtcNow())
            : ShipOtpFormat.Write(record, account.Sid, key.Value.Span);
        return Store.WriteAsync(account, value, actingAs, cancellationToken);
    }

    /// <summary>Waits for this account's turn to change its authenticator; dispose the result to let the next one go.</summary>
    private async Task<IDisposable> LockAsync(DirectoryAccount account, CancellationToken cancellationToken)
    {
        var gate = _locks[(StringComparer.OrdinalIgnoreCase.GetHashCode(account.Sid) & int.MaxValue) % LockStripes];
        await gate.WaitAsync(cancellationToken);
        return new Releaser(gate);
    }

    private (AuthenticatorRecord Record, IReadOnlyList<string> Codes) WithCodes(DirectoryAccount account, byte[] secret, DateTimeOffset created, string? pwmIdentifier)
    {
        ArgumentNullException.ThrowIfNull(account);
        var current = Policy;
        var codes = RecoveryCodeText.Generate(current.RecoveryCodes);
        var pwm = current.PwmFormat && current.Storage == AuthenticatorStorage.DirectoryAttribute;
        var how = pwm ? PwmOtpFormat.NewHash() : null;
        // PWM hashes exactly what is typed, so its codes are hashed as shown (with the dash); SHIP's are normalized first.
        var hashes = codes
            .Select(code => new StoredRecoveryCode(
                how is null ? ShipOtpFormat.HashRecoveryCode(RecoveryCodeText.Normalize(code)!, account.Sid, key.Value.Span) : PwmOtpFormat.Hash(code, how), false))
            .ToList();
        return (new AuthenticatorRecord(secret, created, hashes, pwm ? OtpFormat.Pwm : OtpFormat.Ship, how, pwm ? pwmIdentifier : null), codes);
    }

    /// <summary>The position of the unused recovery code that <paramref name="typed"/> is, or null. Checks them all, so timing doesn't tell which.</summary>
    private int? FindRecoveryCode(DirectoryAccount account, AuthenticatorRecord record, string typed, string normalized)
    {
        string? shipHash = record.Format == OtpFormat.Ship ? ShipOtpFormat.HashRecoveryCode(normalized, account.Sid, key.Value.Span) : null;
        if (record.Format == OtpFormat.Pwm && record.PwmHash is null)
        {
            // PWM only accepts recovery codes when it knows how they were hashed.
            return null;
        }

        int? found = null;
        for (var i = 0; i < record.RecoveryCodes.Count; i++)
        {
            var stored = record.RecoveryCodes[i];
            var match = shipHash is not null
                ? CryptographicOperations.FixedTimeEquals(System.Text.Encoding.UTF8.GetBytes(stored.Hash), System.Text.Encoding.UTF8.GetBytes(shipHash))
                : PwmOtpFormat.Matches(stored, typed, record.PwmHash) | PwmOtpFormat.Matches(stored, normalized, record.PwmHash) |
                  PwmOtpFormat.Matches(stored, RecoveryCodeText.Shown(normalized), record.PwmHash);
            if (match && !stored.Used)
            {
                found ??= i;
            }
        }

        return found;
    }

    private sealed class Releaser(SemaphoreSlim gate) : IDisposable
    {
        public void Dispose() => gate.Release();
    }

    [LoggerMessage(EventId = 1212, Level = LogLevel.Error, Message = "The authenticator of {Account} can't be trusted because Active Directory lets the account write {Attribute} itself, so anyone with its password could replace it; {Consequence}. Remove that permission.")]
    private static partial void LogUserCanWrite(ILogger logger, string account, string attribute, string consequence);

    [LoggerMessage(EventId = 1208, Level = LogLevel.Error, Message = "The authenticator stored for {Account} can't be used: {Reason}. An admin can reset it in the admin console.")]
    private static partial void LogUnreadable(ILogger logger, string account, string reason);
}
