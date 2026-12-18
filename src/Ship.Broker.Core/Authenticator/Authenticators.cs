using System.Security.Cryptography;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace Ship.Broker.Core.Authenticator;

/// <summary>
/// Reading, creating, saving and checking authenticators, in the store and format the policy names. Shared by My profile,
/// sign-in, password recovery and the admin console. Secrets and codes never leave this class except as a new secret
/// being set up.
/// </summary>
public sealed partial class Authenticators(
    IEnumerable<IAuthenticatorStore> stores,
    IOptionsMonitor<AuthenticatorPolicy> policy,
    IAuthenticatorKey key,
    AuthenticatorReplay replay,
    TimeProvider timeProvider,
    ILogger<Authenticators> logger)
{
    public const int SecretLength = 20;
    private static readonly TimeSpan SpentCodeMemory = TimeSpan.FromHours(1);

    private readonly Lock _gate = new();
    private readonly Dictionary<string, DateTimeOffset> _spentCodes = new(StringComparer.Ordinal);

    /// <summary>The policy as it is now; changes saved in Settings apply on the next request.</summary>
    public AuthenticatorPolicy Policy => policy.CurrentValue;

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
    public (AuthenticatorRecord Record, IReadOnlyList<string> Codes) WithNewCodes(DirectoryAccount account, AuthenticatorRecord record)
    {
        ArgumentNullException.ThrowIfNull(record);
        return WithCodes(account, record.Secret, record.CreatedAt ?? timeProvider.GetUtcNow(), record.PwmIdentifier);
    }

    /// <summary>Stores <paramref name="record"/> in its own format, as <paramref name="actingAs"/> where the store has rights.</summary>
    public Task<AuthenticatorWriteOutcome> SaveAsync(DirectoryAccount account, AuthenticatorRecord record, DirectoryAccount actingAs, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(account);
        ArgumentNullException.ThrowIfNull(record);
        var value = record.Format == OtpFormat.Pwm
            ? PwmOtpFormat.Write(record, account.UserPrincipalName, timeProvider.GetUtcNow())
            : ShipOtpFormat.Write(record, account.Sid, key.Value.Span);
        return Store.WriteAsync(account, value, actingAs, cancellationToken);
    }

    public Task<AuthenticatorWriteOutcome> ClearAsync(DirectoryAccount account, DirectoryAccount actingAs, CancellationToken cancellationToken) =>
        Store.WriteAsync(account, null, actingAs, cancellationToken);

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
    /// <paramref name="allowRecoveryCodes"/>, an unused recovery code, which is marked used in the store (as the account) before it counts.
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

        if (!allowRecoveryCodes || RecoveryCodeText.Normalize(typed) is not { } normalized || FindRecoveryCode(account, record, typed!, normalized) is not { } index)
        {
            return AuthenticatorCheck.Wrong;
        }

        // Claimed in memory first, so two requests with the same code can't both get in before the store says it's used.
        var spentKey = account.Sid.ToUpperInvariant() + "|" + record.RecoveryCodes[index].Hash;
        if (!TryClaim(spentKey))
        {
            return AuthenticatorCheck.Replayed;
        }

        var codes = record.RecoveryCodes.Select((code, position) => position == index ? code with { Used = true } : code).ToList();
        try
        {
            if (await SaveAsync(account, record with { RecoveryCodes = codes }, account, cancellationToken) == AuthenticatorWriteOutcome.Written)
            {
                return AuthenticatorCheck.RecoveryCode;
            }
        }
        catch
        {
            Release(spentKey);
            throw;
        }

        Release(spentKey);
        return AuthenticatorCheck.NotSaved;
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

    private bool TryClaim(string spentKey)
    {
        var now = timeProvider.GetUtcNow();
        lock (_gate)
        {
            foreach (var stale in _spentCodes.Where(pair => pair.Value + SpentCodeMemory <= now).Select(pair => pair.Key).ToList())
            {
                _spentCodes.Remove(stale);
            }

            return _spentCodes.TryAdd(spentKey, now);
        }
    }

    private void Release(string spentKey)
    {
        lock (_gate)
        {
            _spentCodes.Remove(spentKey);
        }
    }

    [LoggerMessage(EventId = 1208, Level = LogLevel.Error, Message = "The authenticator stored for {Account} can't be used: {Reason}. An admin can reset it in the admin console.")]
    private static partial void LogUnreadable(ILogger logger, string account, string reason);
}
