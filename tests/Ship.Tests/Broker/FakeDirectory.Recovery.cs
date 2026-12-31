using Ship.Broker.Core;
using Ship.Broker.Core.Recovery;

namespace Ship.Tests.Broker;

// Forgotten passwords: recovery emails, admin markers and group membership per account.
internal sealed partial class FakeDirectory : IRecoveryDirectory
{
    public const string JordanRecoveryEmail = "jordan@personal.example";
    public const string DomainUsers = "S-1-5-21-100-200-300-513";
    public const string DomainAdmins = "S-1-5-21-100-200-300-512";

    /// <summary>Recovery email, adminCount and groups (null: couldn't be read) per SID. Accounts not listed have none of them.</summary>
    public Dictionary<string, (string? Email, int AdminCount, IReadOnlyList<string>? Groups)> Recovery { get; } = new(StringComparer.Ordinal)
    {
        [Jordan.Sid] = (JordanRecoveryEmail, 0, [DomainUsers]),
    };

    public List<string> Unlocked { get; } = [];

    public int Resets { get; private set; }

    /// <summary>Adds an account with recovery details, for tests that need protected or out-of-scope accounts.</summary>
    public DirectoryAccount Add(string rid, string sam, string? email, int adminCount = 0, IReadOnlyList<string>? groups = null, string container = "CN=Users,DC=example,DC=test", bool enabled = true)
    {
        var account = new DirectoryAccount($"S-1-5-21-100-200-300-{rid}", sam, $"{sam}@example.test", sam, $"CN={sam},{container}", enabled);
        Replace(account);
        Recovery[account.Sid] = (email, adminCount, groups ?? [DomainUsers]);
        return account;
    }

    public Task<IReadOnlyList<string>> GetUpnSuffixesAsync(CancellationToken cancellationToken) => Task.FromResult(UpnSuffixes);

    /// <summary>When set, recovery lookups of existing accounts fail the way an LDAP error would.</summary>
    public bool FailRecoveryLookups { get; set; }

    public async Task<RecoveryAccount?> FindRecoveryAccountAsync(string login, CancellationToken cancellationToken)
    {
        var account = await FindByLoginAsync(login, cancellationToken);
        return FailRecoveryLookups && account is not null
            ? throw new InvalidOperationException("The group lookup failed.")
            : ToRecovery(account);
    }

    public async Task<RecoveryAccount?> FindRecoveryAccountBySidAsync(string sid, CancellationToken cancellationToken) =>
        ToRecovery(await FindBySidAsync(sid, cancellationToken));

    /// <summary>Other values of an account's recovery email attribute (otherMailbox is multi-valued), besides the one recovery uses.</summary>
    public Dictionary<string, List<string>> OtherMailboxes { get; } = new(StringComparer.Ordinal);

    /// <summary>How many lookups by recovery email ran, and the limit the last one asked for.</summary>
    public int EmailLookups { get; private set; }

    public int LastEmailLookupLimit { get; private set; }

    public Task<RecoveryEmailMatches> FindRecoveryAccountsByEmailAsync(string address, int limit, CancellationToken cancellationToken)
    {
        EmailLookups++;
        LastEmailLookupLimit = limit;
        var matches = SignInAccounts()
            .Where(account => (Recovery.TryGetValue(account.Sid, out var details) && string.Equals(details.Email, address, StringComparison.OrdinalIgnoreCase)) ||
                (OtherMailboxes.TryGetValue(account.Sid, out var others) && others.Contains(address, StringComparer.OrdinalIgnoreCase)))
            .OrderBy(account => account.Sid, StringComparer.Ordinal)
            .ToList();
        if (FailRecoveryLookups && matches.Count > 0)
        {
            throw new InvalidOperationException("The group lookup failed.");
        }

        return Task.FromResult(matches.Count > limit
            ? new RecoveryEmailMatches([], Truncated: true)
            : new RecoveryEmailMatches([.. matches.Select(account => ToRecovery(account)!)], Truncated: false));
    }

    /// <summary>When set, a reset is applied but then fails the way a lost LDAP response would.</summary>
    public bool LoseResetResponses { get; set; }

    public Task<PasswordResetOutcome> ResetPasswordAsync(DirectoryAccount account, string newPassword, CancellationToken cancellationToken)
    {
        if (LoseResetResponses)
        {
            ChangedPasswords[account.Sid] = newPassword;
            throw new TimeoutException("The server didn't answer.");
        }

        if (newPassword.Length < Policy.MinimumLength)
        {
            return Task.FromResult(PasswordResetOutcome.Rejected);
        }

        Resets++;
        ChangedPasswords[account.Sid] = newPassword;
        return Task.FromResult(PasswordResetOutcome.Reset);
    }

    public Task UnlockAsync(DirectoryAccount account, CancellationToken cancellationToken)
    {
        Unlocked.Add(account.Sid);
        return Task.CompletedTask;
    }

    private RecoveryAccount? ToRecovery(DirectoryAccount? account)
    {
        if (account is null)
        {
            return null;
        }

        var (email, adminCount, groups) = Recovery.TryGetValue(account.Sid, out var details) ? details : (null, 0, [DomainUsers]);
        return new RecoveryAccount(account, email, adminCount, groups);
    }
}
