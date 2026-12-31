using Ship.Broker.Core;
using Ship.Broker.Core.DirectoryText;
using Ship.Channel;

namespace Ship.Tests.Broker;

/// <summary>An in-memory directory with a few known accounts, standing in for Active Directory.</summary>
internal sealed partial class FakeDirectory : IAccountDirectory
{
    public const string Password = "Correct-Horse-1";

    public static readonly DirectoryAccount Jordan = new(
        "S-1-5-21-100-200-300-1105", "jordan.langley", "jordan.langley@example.test", "Jordan Langley", "CN=Jordan Langley,CN=Users,DC=example,DC=test", true);

    public static readonly DirectoryAccount Expired = new(
        "S-1-5-21-100-200-300-1106", "old.timer", "old.timer@example.test", "Old Timer", "CN=Old Timer,CN=Users,DC=example,DC=test", true);

    public static readonly DirectoryAccount BuiltInAdministrator = new(
        "S-1-5-21-100-200-300-500", "Administrator", "Administrator@example.test", "Administrator", "CN=Administrator,CN=Users,DC=example,DC=test", true);

    public static readonly DirectoryAccount Disabled = new(
        "S-1-5-21-100-200-300-1107", "gone.away", "gone.away@example.test", "Gone Away", "CN=Gone Away,CN=Users,DC=example,DC=test", false);

    private readonly List<DirectoryAccount> _accounts = [Jordan, Expired, BuiltInAdministrator, Disabled];
    private int _passwordChecks;

    /// <summary>Makes the lookup by objectGUID or the profile read fail, as when the DC can't be reached.</summary>
    public bool FailObjectGuidLookups { get; set; }

    public bool FailProfileReads { get; set; }

    public Task<DirectoryAccount?> FindByObjectGuidAsync(Guid id, CancellationToken cancellationToken) => FailObjectGuidLookups
        ? Task.FromException<DirectoryAccount?>(new InvalidOperationException("The server is not operational."))
        : Task.FromResult(SignInAccounts().SingleOrDefault(account => account.ObjectGuid == id));

    public int PasswordChecks => Volatile.Read(ref _passwordChecks);

    public bool ProfileMustChange { get; set; }

    public string? PhotoDataUrl { get; set; }

    /// <summary>Makes password checks slow, like a real DC, so concurrent attempts overlap.</summary>
    public TimeSpan CheckDelay { get; set; }

    // The known accounts, plus enabled accounts self-registration created (so they can sign in, in the dev harness too).
    private IEnumerable<DirectoryAccount> SignInAccounts() => _accounts.Concat(Registered.Values.Where(registered => registered.Enabled).Select(registered => registered.Account));

    public void Replace(DirectoryAccount account)
    {
        _accounts.RemoveAll(existing => existing.Sid == account.Sid);
        _accounts.Add(account);
    }

    /// <summary>Like a DC: the AD DNS domain differs from the UPN suffix the accounts use, which is an alternate UPN suffix.</summary>
    public const string DnsDomain = "corp.example.test";

    public static readonly IReadOnlyList<string> UpnSuffixes = [DnsDomain, "example.test"];

    // As in ActiveDirectory: the sAMAccountName, the UPN, or the name before a suffix the directory knows; when that finds
    // two accounts, the one whose UPN is exactly the login wins.
    public Task<DirectoryAccount?> FindByLoginAsync(string login, CancellationToken cancellationToken)
    {
        var matches = SignInAccounts().Where(account =>
            string.Equals(account.SamAccountName, login, StringComparison.OrdinalIgnoreCase) ||
            string.Equals(account.UserPrincipalName, login, StringComparison.OrdinalIgnoreCase) ||
            string.Equals(account.SamAccountName, LoginName.LookupKey(login, UpnSuffixes), StringComparison.OrdinalIgnoreCase)).ToList();
        if (matches.Count > 1)
        {
            matches = [.. matches.Where(account => string.Equals(account.UserPrincipalName, login, StringComparison.OrdinalIgnoreCase))];
        }

        return Task.FromResult(matches.Count == 1 ? matches[0] : null);
    }

    public Task<DirectoryAccount?> FindBySidAsync(string sid, CancellationToken cancellationToken) =>
        Task.FromResult(SignInAccounts().SingleOrDefault(account => account.Sid == sid));

    public async Task<PasswordCheckOutcome> CheckPasswordAsync(DirectoryAccount account, string password, CancellationToken cancellationToken)
    {
        Interlocked.Increment(ref _passwordChecks);
        if (CheckDelay > TimeSpan.Zero)
        {
            await Task.Delay(CheckDelay, cancellationToken);
        }

        var expected = ChangedPasswords.TryGetValue(account.Sid, out var changed) ? changed : RegisteredPassword(account.Sid) ?? Password;
        return password != expected || !account.IsEnabled ? PasswordCheckOutcome.Invalid
            : account.Sid == Expired.Sid && changed is null ? PasswordCheckOutcome.ChangeRequired
            : PasswordCheckOutcome.Valid;
    }

    public static readonly PasswordPolicy Policy = new(10, true, 24, TimeSpan.FromDays(1), TimeSpan.FromDays(90));

    /// <summary>The password each account has after a successful change (accounts not listed use <see cref="Password"/>).</summary>
    public Dictionary<string, string> ChangedPasswords { get; } = new(StringComparer.Ordinal);

    /// <summary>Like OpenLDAP's: one bind with the current password proves it, runs the check before the change and changes it.</summary>
    public async Task<PasswordChangeOutcome> ChangePasswordAsync(
        DirectoryAccount account, string currentPassword, string newPassword, Func<CancellationToken, Task<bool>>? beforeChange, CancellationToken cancellationToken)
    {
        Interlocked.Increment(ref _passwordChecks);
        var expected = ChangedPasswords.TryGetValue(account.Sid, out var changed) ? changed : RegisteredPassword(account.Sid) ?? Password;
        if (currentPassword != expected || !account.IsEnabled)
        {
            return PasswordChangeOutcome.WrongCurrentPassword;
        }

        if (ExpiredNoChange.Contains(account.Sid))
        {
            return PasswordChangeOutcome.ExpiredNoChange;
        }

        if (beforeChange is not null && !await beforeChange(cancellationToken))
        {
            return PasswordChangeOutcome.Stopped;
        }

        if (newPassword.Length < Policy.MinimumLength || newPassword == currentPassword)
        {
            return PasswordChangeOutcome.Rejected;
        }

        ChangedPasswords[account.Sid] = newPassword;
        return PasswordChangeOutcome.Changed;
    }

    /// <summary>Accounts whose (right) current password has expired past its grace logins, as OpenLDAP's ppolicy reports.</summary>
    public HashSet<string> ExpiredNoChange { get; } = new(StringComparer.Ordinal);

    public Task<PasswordPolicy> GetPasswordPolicyAsync(CancellationToken cancellationToken) => Task.FromResult(Policy);

    /// <summary>First names and surnames by SID; accounts not listed have neither.</summary>
    public Dictionary<string, PersonNames> Names { get; } = [];

    public Task<PersonNames> ReadNamesAsync(DirectoryAccount account, CancellationToken cancellationToken) =>
        Task.FromResult(Names.GetValueOrDefault(account.Sid) ?? new PersonNames(null, null));

    public Task<UserProfile> ReadProfileAsUserAsync(DirectoryAccount account, CancellationToken cancellationToken) => FailProfileReads
        ? Task.FromException<UserProfile>(new InvalidOperationException("The server is not operational."))
        : Task.FromResult(new UserProfile(
            account.ToSummary(),
            account.DistinguishedName,
            "Jordan",
            "Langley",
            "M",
            account.UserPrincipalName,
            TextOf(account, ProfileAttributes.RecoveryEmail, "jordan@personal.example"),
            TextOf(account, ProfileAttributes.Mobile, "+1 555 0100"),
            "Owner",
            "IT",
            null,
            ["Domain Users", "Homepage Admin"],
            DateTimeOffset.UtcNow.AddDays(-10),
            ProfileMustChange ? null : DateTimeOffset.UtcNow.AddDays(80),
            false,
            ProfileMustChange,
            PhotoOf(account)));
}
