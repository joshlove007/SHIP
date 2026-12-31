using Ship.Broker.Core;
using Ship.Broker.Core.DirectoryText;
using Ship.Broker.Core.Registration;
using Ship.Core.Naming;

namespace Ship.Tests.Broker;

// Self-registration: an in-memory OU that behaves like AD for the calls the broker makes.
internal sealed partial class FakeDirectory : IRegistrationDirectory
{
    /// <summary>Every account the broker asked to create, including ones later removed.</summary>
    public List<NewDirectoryUser> CreateRequests { get; } = [];

    /// <summary>Accounts that currently exist because of registration, by distinguished name.</summary>
    public Dictionary<string, RegisteredAccount> Registered { get; } = new(StringComparer.OrdinalIgnoreCase);

    public List<string> Deleted { get; } = [];

    /// <summary>Logins that some other object (a group, a contact) already uses.</summary>
    public HashSet<string> OtherNames { get; } = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>sAMAccountNames that someone else takes between the broker's check and its create.</summary>
    public HashSet<string> TakenDuringCreate { get; } = new(StringComparer.OrdinalIgnoreCase);

    public bool FailEnable { get; set; }

    /// <summary>The next create reaches the directory but its answer is lost (the call throws after the account exists).</summary>
    public bool LoseCreateAnswer { get; set; }

    public Task<bool> IsNameTakenAsync(GeneratedAccountNames names, string container, CancellationToken cancellationToken)
    {
        var dn = $"CN={RelativeDistinguishedName.EscapeValue(names.CommonName)},{container}";
        // As in ActiveDirectory: sam@<any suffix lookups drop> as someone's UPN counts as taken too.
        string[] logins = [names.SamAccountName, names.UserPrincipalName, names.Mail, .. UpnSuffixes.Select(suffix => $"{names.SamAccountName}@{suffix}")];
        var taken = Registered.ContainsKey(dn) ||
                    logins.Any(OtherNames.Contains) ||
                    _accounts.Any(account => logins.Contains(account.SamAccountName, StringComparer.OrdinalIgnoreCase) ||
                                             logins.Contains(account.UserPrincipalName, StringComparer.OrdinalIgnoreCase)) ||
                    Registered.Values.Any(existing => logins.Contains(existing.User.Names.SamAccountName, StringComparer.OrdinalIgnoreCase) ||
                                                      logins.Contains(existing.User.Names.UserPrincipalName, StringComparer.OrdinalIgnoreCase));
        return Task.FromResult(taken);
    }

    public Task<bool> CreateDisabledUserAsync(NewDirectoryUser user, CancellationToken cancellationToken)
    {
        CreateRequests.Add(user);
        if (TakenDuringCreate.Remove(user.Names.SamAccountName))
        {
            OtherNames.Add(user.Names.SamAccountName);
            return Task.FromResult(false);
        }

        Registered.Add(user.DistinguishedName, new RegisteredAccount(user, null, false) { Sid = $"S-1-5-21-100-200-300-{Interlocked.Increment(ref _lastRegisteredRid)}" });
        if (LoseCreateAnswer)
        {
            LoseCreateAnswer = false;
            throw new TimeoutException("The LDAP server didn't answer in time.");
        }

        return Task.FromResult(true);
    }

    /// <summary>Rejects passwords like a DC with <see cref="Policy"/>: too short, or containing the login.</summary>
    public Task<InitialPasswordOutcome> SetInitialPasswordAsync(string distinguishedName, string password, CancellationToken cancellationToken)
    {
        var account = Registered[distinguishedName];
        if (password.Length < Policy.MinimumLength || password.Contains(account.User.Names.SamAccountName, StringComparison.OrdinalIgnoreCase))
        {
            return Task.FromResult(InitialPasswordOutcome.Rejected);
        }

        Registered[distinguishedName] = account with { Password = password };
        return Task.FromResult(InitialPasswordOutcome.Set);
    }

    public Task EnableAsync(string distinguishedName, CancellationToken cancellationToken)
    {
        if (FailEnable)
        {
            throw new InvalidOperationException("The server is unwilling to perform.");
        }

        Registered[distinguishedName] = Registered[distinguishedName] with { Enabled = true };
        return Task.CompletedTask;
    }

    public List<(string DistinguishedName, string? Replacement)> PendingMarksReplaced { get; } = [];

    public Task ReplacePendingMarkAsync(string distinguishedName, string? replacement, CancellationToken cancellationToken)
    {
        PendingMarksReplaced.Add((distinguishedName, replacement));
        return Task.CompletedTask;
    }

    public Task DeleteAsync(string distinguishedName, CancellationToken cancellationToken)
    {
        Registered.Remove(distinguishedName);
        Deleted.Add(distinguishedName);
        return Task.CompletedTask;
    }

    public Task<bool> DeleteIfCreatedAsync(NewDirectoryUser user, CancellationToken cancellationToken)
    {
        if (!Registered.TryGetValue(user.DistinguishedName, out var existing) || existing.User.Marker != user.Marker)
        {
            return Task.FromResult(false);
        }

        Registered.Remove(user.DistinguishedName);
        Deleted.Add(user.DistinguishedName);
        return Task.FromResult(true);
    }

    private int _lastRegisteredRid = 5000;

    // The password a registered account was given, until it's changed.
    private string? RegisteredPassword(string sid) => Registered.Values.FirstOrDefault(registered => registered.Sid == sid)?.Password;

    public sealed record RegisteredAccount(NewDirectoryUser User, string? Password, bool Enabled)
    {
        /// <summary>A made-up SID, as AD would give the new account.</summary>
        public string Sid { get; init; } = string.Empty;

        public DirectoryAccount Account =>
            new(Sid, User.Names.SamAccountName, User.Names.UserPrincipalName, User.Names.DisplayName, User.DistinguishedName, Enabled);
    }
}
