using Ship.Channel;
using Ship.Core.Directory;

namespace Ship.Portal.Components.Admin;

/// <summary>The Account tab as the admin is editing it, before it's saved.</summary>
internal sealed class AccountDraft
{
    public bool MustChangePassword { get; set; }

    public bool CannotChangePassword { get; set; }

    public bool PasswordNeverExpires { get; set; }

    public bool ReversibleEncryption { get; set; }

    public bool Disabled { get; set; }

    public bool SmartCardRequired { get; set; }

    public bool NotDelegated { get; set; }

    public bool UseDesKeyOnly { get; set; }

    public bool NoPreauthRequired { get; set; }

    public bool Aes128 { get; set; }

    public bool Aes256 { get; set; }

    public bool NeverExpires { get; set; }

    /// <summary>The last local day the account may be used ("End of").</summary>
    public DateTime? ExpiresAfter { get; set; }

    /// <summary>The logonHours value (UTC), null for any time.</summary>
    public string? LogonHours { get; set; }

    public bool AllComputers { get; set; }

    public string Workstations { get; set; } = string.Empty;

    /// <summary>The "End of" day the account showed when the tab was read, so leaving it alone keeps the exact stored value.</summary>
    public DateTime? ReadExpiresAfter { get; init; }

    /// <summary>pwdLastSet is 0 but ignored while the password never expires (<see cref="AdminAccountTab.MustChangeWaiting"/>).</summary>
    public bool MustChangeWaiting { get; init; }

    /// <summary>Whether the user will have to change their password at next logon once this is saved.</summary>
    public bool MustChangeAfterSave => MustChangePassword || (MustChangeWaiting && !PasswordNeverExpires);

    public static AccountDraft From(AdminAccountTab tab, DateTime? expiresAfter)
    {
        ArgumentNullException.ThrowIfNull(tab);
        var state = tab.State;
        var options = state.Options;
        return new AccountDraft
        {
            MustChangeWaiting = tab.MustChangeWaiting,
            MustChangePassword = state.MustChangePassword,
            CannotChangePassword = state.CannotChangePassword == true,
            PasswordNeverExpires = options.PasswordNeverExpires,
            ReversibleEncryption = options.ReversibleEncryption,
            Disabled = options.Disabled,
            SmartCardRequired = options.SmartCardRequired,
            NotDelegated = options.NotDelegated,
            UseDesKeyOnly = options.UseDesKeyOnly,
            NoPreauthRequired = options.NoPreauthRequired,
            Aes128 = options.Aes128,
            Aes256 = options.Aes256,
            NeverExpires = expiresAfter is null,
            ExpiresAfter = expiresAfter,
            ReadExpiresAfter = expiresAfter,
            LogonHours = state.LogonHours,
            AllComputers = state.Workstations.Count == 0,
            Workstations = string.Join(", ", state.Workstations),
        };
    }

    public IReadOnlyList<string> WorkstationList => AllComputers ? [] : AccountRestrictions.SplitWorkstations(Workstations);

    /// <summary>Why the "Log on to" list can't be saved, or null.</summary>
    public string? WorkstationsProblem => AllComputers ? null
        : WorkstationList.Count == 0 ? "List at least one computer, or choose all computers."
        : AccountRestrictions.WorkstationsProblem(WorkstationList);

    /// <summary>Why the options can't be saved together, or null.</summary>
    public string? Conflict =>
        MustChangePassword && PasswordNeverExpires ? "\"User must change password at next logon\" doesn't work while \"Password never expires\" is on: Windows ignores it. Turn one of them off."
        : MustChangeAfterSave && CannotChangePassword ? "The user would have to change their password at next logon but wouldn't be allowed to, so they couldn't sign in. Turn one of them off."
        : null;

    /// <summary>
    /// The state to save. <paramref name="seen"/> is the tab as read; expiry keeps the stored value unless the admin picked
    /// something else, and <paramref name="endOfDay"/> is the FILETIME the browser worked out for a newly picked day.
    /// </summary>
    public AdminAccountState ToState(AdminAccountState seen, long? endOfDay)
    {
        ArgumentNullException.ThrowIfNull(seen);
        var neverRead = seen.AccountExpires is null or 0 or AccountRestrictions.NeverExpires;
        var expires = NeverExpires
            ? (neverRead ? seen.AccountExpires : AccountRestrictions.NeverExpires)
            : ExpiresAfter == ReadExpiresAfter && !neverRead ? seen.AccountExpires : endOfDay;
        return new AdminAccountState(
            new AdminAccountOptions(PasswordNeverExpires, ReversibleEncryption, Disabled, SmartCardRequired, NotDelegated, UseDesKeyOnly, NoPreauthRequired, Aes128, Aes256),
            MustChangePassword,
            seen.CannotChangePassword is null ? null : CannotChangePassword,
            expires,
            LogonHours,
            AllComputers ? [] : WorkstationList);
    }

    /// <summary>Whether a newly picked expiry day has to be turned into a stored value.</summary>
    public bool NeedsEndOfDay(AdminAccountState seen)
    {
        ArgumentNullException.ThrowIfNull(seen);
        var neverRead = seen.AccountExpires is null or 0 or AccountRestrictions.NeverExpires;
        return !NeverExpires && ExpiresAfter is not null && (neverRead || ExpiresAfter != ReadExpiresAfter);
    }
}
