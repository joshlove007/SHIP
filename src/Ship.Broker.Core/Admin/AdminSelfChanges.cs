using System.Globalization;
using System.Text;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Ship.Broker.Core.DirectoryText;
using Ship.Channel;
using Ship.Core.Directory;

namespace Ship.Broker.Core.Admin;

/// <summary>
/// The one rule for an admin changing their own account in the Account, Organization and All attributes tabs.
/// With <see cref="AdminPolicy.AllowSelfChanges"/> on, those tabs may change it even though it's protected and
/// <see cref="AdminPolicy.AllowProtectedAccounts"/> is off; it always needs a recent sign-in, and each change is recorded as
/// event 7602. With it off, the Account tab stays locked and the All attributes tab refuses what could lock the admin out.
/// The lockout guards here (<see cref="AccountGuard"/>, <see cref="AttributeGuardAsync"/>) apply either way: SHIP never lets
/// an admin disable their own account, take away their own primary group or set "must change" with "cannot change", and
/// expiry, logon hours, "Log on to" and smart card changes that could lock them out need their confirmation.
/// </summary>
public sealed partial class AdminSelfChanges(
    IOptionsMonitor<AdminPolicy> policy, IAdminAccountDirectory accounts, AdminObjects objects, TimeProvider timeProvider, ILogger<AdminSelfChanges> logger)
{
    /// <summary>What the Account tab says about the admin's own account while self changes are off.</summary>
    public const string OffNote =
        "These are your own account's settings. Change them from another admin account, so you can't lock yourself out, or turn on \"Let admins change their own account\" in Settings.";

    private const long AccountDisabled = 0x2;
    private const long SmartCardRequired = 0x40000;

    /// <summary>The account-type bits of userAccountControl (temporary duplicate, normal, the trust accounts).</summary>
    private const long AccountTypes = 0x100 | 0x200 | 0x800 | 0x1000 | 0x2000;

    /// <summary>What could stop the admin's own account from signing in, which the All attributes tab doesn't change while self changes are off.</summary>
    public static IReadOnlySet<string> LockoutAttributes { get; } =
        new HashSet<string>(StringComparer.OrdinalIgnoreCase) { "userAccountControl", "accountExpires", "userWorkstations", "logonHours" };

    /// <summary>Whether admins may change their own account in the tabs (<see cref="AdminPolicy.AllowSelfChanges"/>), as the policy says now.</summary>
    public bool Allowed => policy.CurrentValue.AllowSelfChanges;

    /// <summary>
    /// Whether the object (<paramref name="id"/>, with its <paramref name="sid"/> when that could be read) may be the admin's
    /// own account, for the lockout guards: by objectGUID when the admin's is known, otherwise by SID, and true when neither
    /// can tell, so the guards apply rather than being skipped.
    /// </summary>
    public static bool IsSelf(AdminSession admin, Guid id, string? sid) => Identify(admin, id, sid) != false;

    /// <summary>The same for an object of any kind: only a user can be the admin's own account.</summary>
    public static bool IsSelf(AdminSession admin, AdminObjectKind kind, Guid id, string? sid) => kind == AdminObjectKind.User && IsSelf(admin, id, sid);

    /// <summary>Whether the object is surely the admin's own account (for what self changes allow, never for the guards).</summary>
    public static bool IsSurelySelf(AdminSession admin, Guid id, string? sid) => Identify(admin, id, sid) == true;

    private static bool? Identify(AdminSession admin, Guid id, string? sid)
    {
        ArgumentNullException.ThrowIfNull(admin);
        // objectSid is unique in the domain, so a matching one settles it; otherwise the objectGUID does, when it's known.
        if (!string.IsNullOrEmpty(sid) && string.Equals(sid, admin.Account.Sid, StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        if (admin.AccountId is { } mine)
        {
            return mine == id;
        }

        return string.IsNullOrEmpty(sid) ? null : false;
    }

    /// <summary>
    /// Whether a tab change to the object is the admin changing their own account with self changes on: then the
    /// protected-account switch doesn't apply, and a recent sign-in always does.
    /// </summary>
    public bool Applies(AdminSession? admin, Guid id, string? sid) => admin is not null && IsSurelySelf(admin, id, sid) && Allowed;

    /// <summary>
    /// The lockout guards for an Account tab change to the admin's own account: a refusal (<see cref="AdminErrorCodes.SelfAction"/>,
    /// or <see cref="AdminErrorCodes.SelfLockoutUnconfirmed"/> when a risky change wasn't confirmed), or null with the risks the
    /// admin confirmed (for the audit log).
    /// </summary>
    public async Task<(Refusal? Refused, IReadOnlyList<string> Confirmed)> AccountGuardAsync(
        AdminSession admin, AdminAccountTabs.Read read, AdminAccountTabs.Plan plan, bool confirmed, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(admin);
        ArgumentNullException.ThrowIfNull(read);
        ArgumentNullException.ThrowIfNull(plan);
        // "Cannot change password" as it ends up: what this change sets, or what's there now (null when it can't be read).
        var finalCannot = plan.CannotChangePassword ?? read.Tab.State.CannotChangePassword;
        var pwdLastSet = read.Source.Values.Text(AdminAccountFields.MustChangePassword);
        var flags = read.Tab.UserAccountControl;
        if (BecomesMustChange(plan.Modifications, pwdLastSet, flags) && MustChangeRefusal(finalCannot) is { } refused)
        {
            return (refused, []);
        }

        if (ClearsNeverExpires(plan.Modifications, flags) && finalCannot != false)
        {
            return (NeverExpiresRefusal, []);
        }

        if (plan.CannotChangePassword == true && !await NeverExpiresAsync(admin, read.Source.Summary.Id, plan.Modifications, pwdLastSet, flags, cancellationToken))
        {
            return (new Refusal(AdminErrorCodes.SelfAction,
                "With \"User cannot change password\" on, you couldn't change your password when it expires, so you couldn't sign in. Turn on \"Password never expires\" in the same change (or set a password policy that never expires), or leave this off.",
                "admin tried to deny themselves changing their password without proof their password never expires"), []);
        }

        return Guard(plan.Modifications, confirmed);
    }

    private static readonly Refusal NeverExpiresRefusal = new(AdminErrorCodes.SelfAction,
        "With \"Password never expires\" off your password could expire at once, and with \"User cannot change password\" on (or SHIP can't read whether it is) you couldn't change it, so you couldn't sign in. Turn off \"User cannot change password\" first.",
        "admin tried to turn off password never expires on their own account while it may not change its password, or that couldn't be read");

    /// <summary>Whether the change turns "Password never expires" off (or SHIP can't tell it was on).</summary>
    private static bool ClearsNeverExpires(IReadOnlyList<AdminModification> modifications, long? flags)
    {
        if (modifications.FirstOrDefault(modification => Is(modification, "userAccountControl")) is not { } options)
        {
            return false;
        }

        var after = Number(Final(options));
        return (after is not { } final || (final & PasswordFlags.DontExpirePassword) == 0) &&
               (flags is not { } before || (before & PasswordFlags.DontExpirePassword) != 0);
    }

    /// <summary>
    /// Proof the password will never have to be changed: "Password never expires" ends up on, or pwdLastSet is set (not 0)
    /// and msDS-UserPasswordExpiryTimeComputed is exactly 0x7FFFFFFFFFFFFFFF, the value AD gives for never (MS-ADTS). An
    /// expiry date, however far off, isn't proof: once it passes the admin couldn't change the password. The computed value
    /// describes the account before the change, and AD gives "never" for "Password never expires" and "Smart card is
    /// required" whatever the policy says, so it's no proof when the change turns either off (or SHIP can't tell whether
    /// they were on). Anything unreadable is no proof.
    /// </summary>
    private async Task<bool> NeverExpiresAsync(
        AdminSession admin, Guid account, IReadOnlyList<AdminModification> modifications, string? pwdLastSet, long? flags, CancellationToken cancellationToken)
    {
        var changedFlags = modifications.FirstOrDefault(modification => Is(modification, "userAccountControl"));
        var finalFlags = changedFlags is not null ? Number(Final(changedFlags)) : flags;
        if (finalFlags is { } final && (final & PasswordFlags.DontExpirePassword) != 0)
        {
            return true;
        }

        if (changedFlags is not null &&
            (Clears(flags, finalFlags, PasswordFlags.SmartcardRequired) || Clears(flags, finalFlags, PasswordFlags.DontExpirePassword)))
        {
            return false;
        }

        if (pwdLastSet is null || pwdLastSet.Trim() == "0" || objects.Rules.NeverRead.Contains(ExpiryAttribute))
        {
            return false;
        }

        var entry = await objects.ReadInDomainAsync(admin.Account, AdminTarget.FromGuid(account), [ExpiryAttribute], 1, cancellationToken);
        return entry?.Number(ExpiryAttribute) == long.MaxValue;
    }

    /// <summary>Whether <paramref name="bit"/> may go from on to off: on (or unknown) before, off (or unknown) after.</summary>
    private static bool Clears(long? before, long? after, int bit) =>
        (before is not { } old || (old & bit) != 0) && (after is not { } now || (now & bit) == 0);

    private const string ExpiryAttribute = "msDS-UserPasswordExpiryTimeComputed";

    /// <summary>
    /// The same guards for an All attributes change to the admin's own account, plus the ones only that tab can reach: the
    /// primary group, and "must change" (pwdLastSet 0, or turning off "Password never expires" while it's 0) while "cannot
    /// change" is set or can't be read. Run whether self changes are on or off.
    /// </summary>
    public async Task<(Refusal? Refused, IReadOnlyList<string> Confirmed)> AttributeGuardAsync(
        AdminSession admin, AdminSheetSource source, IReadOnlyList<AdminModification> modifications, bool confirmed, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(admin);
        ArgumentNullException.ThrowIfNull(source);
        ArgumentNullException.ThrowIfNull(modifications);
        if (modifications.Any(modification => Is(modification, "primaryGroupID")))
        {
            return (new Refusal(AdminErrorCodes.SelfAction,
                "You can't change your own primary group here: changing it takes you out of the old one, and SHIP can't be sure you'd stay in the admin group. Ask another admin.",
                "admin tried to change their own primary group"), []);
        }

        if (modifications.FirstOrDefault(modification => Is(modification, "sAMAccountName")) is { } name && NameRefusal(admin, Final(name)) is { } badName)
        {
            return (badName, []);
        }

        var flags = DirectoryText.AccountAttributeText.UserAccountControl(source.Head.Text("userAccountControl"));
        var becomesMustChange = BecomesMustChange(modifications, source.Values.Text("pwdLastSet"), flags);
        var clearsNeverExpires = ClearsNeverExpires(modifications, flags);
        if (becomesMustChange || clearsNeverExpires)
        {
            var cannotChange = await ReadCannotChangePasswordAsync(admin, source.Summary.Id, cancellationToken);
            if (becomesMustChange && MustChangeRefusal(cannotChange) is { } refused)
            {
                return (refused, []);
            }

            if (clearsNeverExpires && cannotChange != false)
            {
                return (NeverExpiresRefusal, []);
            }
        }

        return Guard(modifications, confirmed);
    }

    /// <summary>
    /// Whether the change could make Windows ask for a new password at next logon when it didn't before: pwdLastSet ends up 0
    /// and "Password never expires" ends up off. A pwdLastSet or userAccountControl SHIP couldn't read counts as the risky
    /// value, so a change touching either one is then checked like one that turns "must change" on.
    /// </summary>
    /// <summary>
    /// Whether the account is denied changing its password, for the lockout guards: null when that can't be read, including
    /// in direct LDAP mode, which doesn't read permissions at all (there it's unknown, so the guard refuses rather than fails).
    /// </summary>
    public async Task<bool?> ReadCannotChangePasswordAsync(AdminSession admin, Guid account, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(admin);
        try
        {
            return await accounts.ReadCannotChangePasswordAsync(admin.Account, account, cancellationToken);
        }
        catch (NotSupportedException)
        {
            return null;
        }
    }

    /// <summary>
    /// Why a new sAMAccountName for the admin's own account is refused: SHIP's sign-in wouldn't take it (it ends with $, like a
    /// computer's, or is empty), so they'd be signed out for good. Null when it's fine.
    /// </summary>
    public static Refusal? NameRefusal(AdminSession admin, string? samAccountName)
    {
        ArgumentNullException.ThrowIfNull(admin);
        return !string.IsNullOrWhiteSpace(samAccountName) && AccountPolicy.CanSignIn(admin.Account with { SamAccountName = samAccountName.Trim(), IsEnabled = true })
            ? null
            : new Refusal(AdminErrorCodes.SelfAction,
                "SHIP doesn't sign in accounts with that pre-Windows 2000 name (one ending with $ is taken for a computer's), so you couldn't sign in again. Choose another name.",
                "admin tried to give their own account a sAMAccountName SHIP doesn't sign in");
    }

    private static bool BecomesMustChange(IReadOnlyList<AdminModification> modifications, string? pwdLastSet, long? flags)
    {
        var changedPwdLastSet = modifications.FirstOrDefault(modification => Is(modification, "pwdLastSet"));
        var changedFlags = modifications.FirstOrDefault(modification => Is(modification, "userAccountControl"));
        if (changedPwdLastSet is null && changedFlags is null)
        {
            return false;
        }

        var finalPwdLastSet = changedPwdLastSet is not null ? Final(changedPwdLastSet) : pwdLastSet;
        var finalFlags = changedFlags is not null ? Number(Final(changedFlags)) : flags;
        var after = (finalPwdLastSet is null || finalPwdLastSet.Trim() == "0") &&
                    (finalFlags is not { } final || (final & PasswordFlags.DontExpirePassword) == 0);
        var before = pwdLastSet?.Trim() == "0" && flags is { } current && (current & PasswordFlags.DontExpirePassword) == 0;
        return after && !before;
    }

    private static Refusal? MustChangeRefusal(bool? cannotChange) => cannotChange switch
    {
        false => null,
        null => new Refusal(AdminErrorCodes.SelfAction,
            "SHIP couldn't read whether you may change your own password, so it doesn't make you change it at next logon.",
            "admin tried to make their own account change its password while whether it may change it couldn't be read"),
        true => new Refusal(AdminErrorCodes.SelfAction,
            "You'd have to change your password at next logon but wouldn't be allowed to, so you couldn't sign in. Turn off \"User cannot change password\" first.",
            "admin tried to make their own account change its password while it can't change it"),
    };

    private (Refusal? Refused, IReadOnlyList<string> Confirmed) Guard(IReadOnlyList<AdminModification> modifications, bool confirmed)
    {
        var risks = new List<(string Message, string Reason)>();
        if (modifications.FirstOrDefault(modification => Is(modification, "userAccountControl")) is { } options)
        {
            var before = options.Remove.Count > 0 ? Number(options.Remove[0]) : null;
            if (Number(Final(options)) is not { } after)
            {
                return (new Refusal(AdminErrorCodes.SelfAction, "Your own account's options (userAccountControl) can't be cleared.", "admin tried to clear their own userAccountControl"), []);
            }

            if ((after & AccountDisabled) != 0)
            {
                return (new Refusal(AdminErrorCodes.SelfAction, "You can't disable your own account.", "admin tried to disable their own account"), []);
            }

            if (before is not { } old || (old & AccountTypes) != (after & AccountTypes))
            {
                return (new Refusal(AdminErrorCodes.SelfAction, "You can't change what kind of account your own account is.", "admin tried to change their own account type"), []);
            }

            if ((after & SmartCardRequired) != 0 && (old & SmartCardRequired) == 0)
            {
                risks.Add(("With \"Smart card is required\" on, Active Directory gives your account a random password, so signing in to SHIP with your password would stop working.",
                    "smart card required"));
            }
        }

        if (modifications.FirstOrDefault(modification => Is(modification, "accountExpires")) is { } expiry)
        {
            var value = Final(expiry);
            if (value is not null && (!long.TryParse(value, NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out var expires) ||
                                      AccountRestrictions.Expires(expires) is { } at && at <= timeProvider.GetUtcNow()))
            {
                risks.Add(("Your account would expire right away, so you couldn't sign in anywhere, SHIP included.", "account expiry in the past"));
            }
        }

        if (modifications.FirstOrDefault(modification => Is(modification, "logonHours")) is { Add: var hoursValues } && hoursValues.Count > 0)
        {
            var hex = Convert.ToHexString(hoursValues[0]);
            var week = AccountRestrictions.IsLogonHours(hex) ? AccountRestrictions.Hours(hex) : null;
            if (week is null || week.All(allowed => !allowed))
            {
                risks.Add(("Your logon hours wouldn't allow any time at all, so you couldn't sign in anywhere, SHIP included.", "logon hours deny every hour"));
            }
            else
            {
                var now = timeProvider.GetUtcNow().UtcDateTime;
                if (!week[((int)now.DayOfWeek * 24) + now.Hour])
                {
                    risks.Add(("Your logon hours wouldn't include this hour, so you couldn't sign in again until an allowed hour.", "logon hours deny the current hour"));
                }
            }
        }

        if (modifications.FirstOrDefault(modification => Is(modification, "userWorkstations")) is { } workstations &&
            !string.IsNullOrWhiteSpace(Final(workstations)))
        {
            risks.Add(("Your account could only sign in on the computers you listed. Windows checks that list for sign-ins to SHIP too (they happen on the domain controller), so they may stop working if it isn't on the list.",
                "log on to limited to some computers"));
        }

        if (risks.Count > 0 && !confirmed)
        {
            return (new Refusal(AdminErrorCodes.SelfLockoutUnconfirmed,
                "This could lock you out of your own account. " + string.Join(" ", risks.Select(risk => risk.Message)) + " Confirm to save it anyway.",
                "a change that could lock the admin out of their own account wasn't confirmed (" + string.Join(", ", risks.Select(risk => risk.Reason)) + ")"), []);
        }

        return (null, [.. risks.Select(risk => risk.Reason)]);
    }

    /// <summary>Records a change an admin made to their own account (event 7602), with any lockout risks they confirmed.</summary>
    public void Changed(AdminSession admin, string action, IReadOnlyList<string> confirmed)
    {
        ArgumentNullException.ThrowIfNull(admin);
        ArgumentNullException.ThrowIfNull(confirmed);
        LogChanged(logger, admin.Account.SamAccountName, action, confirmed.Count == 0 ? "none" : string.Join(", ", confirmed));
    }

    private static bool Is(AdminModification modification, string name) => string.Equals(modification.Name, name, StringComparison.OrdinalIgnoreCase);

    /// <summary>The single value an attribute ends up with, or null when the change clears it.</summary>
    private static string? Final(AdminModification modification) =>
        modification.Add.Count > 0 ? Encoding.UTF8.GetString(modification.Add[0]) : null;

    private static long? Number(string? text) =>
        long.TryParse(text, NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out var value) ? value : null;

    private static long? Number(byte[]? raw) => raw is null ? null : Number(Encoding.UTF8.GetString(raw));

    /// <summary>Why a change to the admin's own account is refused: the code and message for the portal, the reason for the log.</summary>
    public sealed record Refusal(string Code, string Message, string Reason);

    [LoggerMessage(EventId = 7602, Level = LogLevel.Warning, Message = "Admin {Admin} changed their own account: {Action}. Lockout risks they confirmed: {Confirmed}.")]
    private static partial void LogChanged(ILogger logger, string admin, string action, string confirmed);
}
