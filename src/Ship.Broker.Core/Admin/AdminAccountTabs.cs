using System.Globalization;
using System.Text;
using Microsoft.Extensions.Options;
using Ship.Broker.Core.DirectoryText;
using Ship.Channel;
using Ship.Core.Directory;

namespace Ship.Broker.Core.Admin;

/// <summary>
/// A user's Account tab: account options (userAccountControl and msDS-SupportedEncryptionTypes, changed bit by bit), "must
/// change password" (pwdLastSet), "cannot change password" (the account's permissions), expiry, logon hours and "Log on to".
/// Everything is read and written as the admin, so Active Directory's own permissions decide; the rules here come on top.
/// </summary>
public sealed class AdminAccountTabs(
    AdminObjects objects, AdminAttributeSheets sheets, IAdminAccountDirectory accounts, AdminSelfChanges selfChanges, IOptionsMonitor<AdminPolicy> policy)
{
    /// <summary>What the tab says about the admin's own account while self changes (<see cref="AdminPolicy.AllowSelfChanges"/>) are off.</summary>
    public const string SelfNote = AdminSelfChanges.OffNote;

    /// <summary>The attributes the tab reads and writes.</summary>
    public static IReadOnlyList<string> Attributes { get; } =
    [
        AdminAccountFields.Options, AdminAccountFields.MustChangePassword, AdminAccountFields.AccountExpires, AdminAccountFields.LogonHours,
        AdminAccountFields.Workstations, AdminAccountFields.EncryptionTypes,
    ];

    /// <summary>The account options on the tab, by their userAccountControl bit (and how the audit log names them).</summary>
    private static readonly (long Bit, string Name, Func<AdminAccountOptions, bool> Read)[] OptionBits =
    [
        (0x10000, "password never expires", options => options.PasswordNeverExpires),
        (0x80, "store password using reversible encryption", options => options.ReversibleEncryption),
        (0x2, "account is disabled", options => options.Disabled),
        (0x40000, "smart card is required", options => options.SmartCardRequired),
        (0x100000, "account is sensitive and cannot be delegated", options => options.NotDelegated),
        (UseDesKeyOnly, "use Kerberos DES encryption types", options => options.UseDesKeyOnly),
        (0x400000, "do not require Kerberos preauthentication", options => options.NoPreauthRequired),
    ];

    /// <summary>The AES bits of msDS-SupportedEncryptionTypes.</summary>
    private static readonly (long Bit, string Name, Func<AdminAccountOptions, bool> Read)[] EncryptionBits =
    [
        (0x8, "supports Kerberos AES 128", options => options.Aes128),
        (0x10, "supports Kerberos AES 256", options => options.Aes256),
    ];

    private const long UseDesKeyOnly = 0x200000;
    private const long AccountDisabled = 0x2;
    private const long DontExpirePassword = PasswordFlags.DontExpirePassword;

    /// <summary>
    /// Options that make the account easier to attack when turned on (reversible encryption, no Kerberos preauthentication)
    /// or when turned off (a protection). The broker writes a warning event when one changes that way.
    /// </summary>
    private static readonly (long Bit, bool WeakWhenOn)[] Weakening = [(0x80, true), (0x400000, true), (0x40000, false), (0x100000, false)];

    /// <summary>The tab as read, with what it was built from.</summary>
    public sealed record Read(AdminSheetSource Source, AdminAccountTab Tab);

    /// <summary>The changes to make, or why they're refused.</summary>
    /// <param name="CannotChangePassword">The new "cannot change password" setting, when it changes.</param>
    /// <param name="Changes">What changes, for the audit log (names of options and attributes, never values).</param>
    /// <param name="Weakened">Options that make the account easier to attack, now that they changed.</param>
    public sealed record Plan(
        IReadOnlyList<AdminModification> Modifications,
        bool? CannotChangePassword,
        bool NeedsRecentSignIn,
        IReadOnlyList<string> Changes,
        IReadOnlyList<string> Weakened,
        (string Code, string Message, string Reason)? Refusal)
    {
        public static Plan Refused(string code, string message, string reason) => new([], null, false, [], [], (code, message, reason));
    }

    private const string UnreadableOptions = "SHIP couldn't read this account's options (userAccountControl), so it can't show or change them.";

    /// <summary>The account's userAccountControl, or null when it's missing or can't be read (then nothing is decided from it).</summary>
    private static long? OptionsFlags(AdminSheetSource source) =>
        DirectoryText.AccountAttributeText.UserAccountControl(source.Head.Text(AdminAccountFields.Options)) is { } flags ? flags : null;

    /// <summary>The user's Account tab as <paramref name="admin"/> can read it; null when the user isn't there (or not visible).</summary>
    public async Task<Read?> ReadAsync(AdminSession admin, AdminTarget target, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(admin);
        if (await sheets.ReadAsync(admin.Account, target, cancellationToken, Attributes) is not { } source)
        {
            return null;
        }

        // A read that fails counts as permissions SHIP can't read (the option is shown as unknown and locked).
        var cannotChange = source.Summary.Kind == AdminObjectKind.User
            ? !await PasswordChangeAllowed.MayChangeAsync(accounts, admin.Account, source.Summary.Id, cancellationToken)
            : null;
        return new Read(source, Describe(admin, source, cannotChange));
    }

    private AdminAccountTab Describe(AdminSession admin, AdminSheetSource source, bool? cannotChange)
    {
        var values = source.Values;
        // A userAccountControl that can't be read is shown as disabled (the strict reading) and can't be changed here.
        var readFlags = OptionsFlags(source);
        var flags = readFlags ?? AccountDisabled;
        var encryption = values.Number(AdminAccountFields.EncryptionTypes);
        var neverRead = objects.Rules.NeverRead;
        var readOnly = policy.CurrentValue.ReadOnly;
        var isSelf = AdminSelfChanges.IsSelf(admin, source.Summary.Id, AdminObjectText.SidText(source.Head.Bytes("objectSid")));
        var note = isSelf && !selfChanges.Allowed ? SelfNote : sheets.EditingNote(source, curated: true, editor: admin);

        var locked = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var attribute in Attributes)
        {
            var reason = note
                ?? (neverRead.Contains(attribute) ? "Hidden by the broker policy."
                : readOnly.Contains(attribute) ? "Read-only in the broker policy."
                : !source.Allowed.Contains(attribute) ? "It isn't an attribute of this account."
                : !source.Effective.Contains(attribute) ? "Active Directory doesn't let you change it."
                : null);
            if (reason is not null)
            {
                locked[attribute] = reason;
            }
        }

        var permissions = note
            ?? (readOnly.Contains("nTSecurityDescriptor") ? "Read-only in the broker policy."
            : cannotChange is null ? "SHIP couldn't read this account's permissions, so it can't show or change this."
            : null);
        if (permissions is not null)
        {
            locked[AdminAccountFields.CannotChangePassword] = permissions;
        }

        if (readFlags is null && note is null)
        {
            locked[AdminAccountFields.Options] = UnreadableOptions;
            locked[AdminAccountFields.MustChangePassword] = UnreadableOptions;
        }

        var hours = values.Bytes(AdminAccountFields.LogonHours);
        var options = new AdminAccountOptions(
            PasswordNeverExpires: Has(flags, 0x10000),
            ReversibleEncryption: Has(flags, 0x80),
            Disabled: Has(flags, 0x2),
            SmartCardRequired: Has(flags, 0x40000),
            NotDelegated: Has(flags, 0x100000),
            UseDesKeyOnly: Has(flags, UseDesKeyOnly),
            NoPreauthRequired: Has(flags, 0x400000),
            Aes128: Has(encryption ?? 0, 0x8),
            Aes256: Has(encryption ?? 0, 0x10));
        var state = new AdminAccountState(
            options,
            PasswordFlags.MustChange(values.Text(AdminAccountFields.MustChangePassword), unchecked((int)flags)),
            cannotChange,
            values.Number(AdminAccountFields.AccountExpires),
            hours is null ? null : Convert.ToHexString(hours),
            AccountRestrictions.SplitWorkstations(values.Text(AdminAccountFields.Workstations)));
        return new AdminAccountTab(
            source.Summary, state, flags, encryption, note, locked,
            [.. Attributes.Where(neverRead.Contains)],
            values.Text(AdminAccountFields.MustChangePassword) == "0" && Has(flags, DontExpirePassword),
            isSelf);
    }

    /// <summary>
    /// Works out the changes from what the admin saw to what they want, against the account as just read: options change bit
    /// by bit on the value read now, while expiry, logon hours and workstations must still be what the admin saw.
    /// </summary>
    public static Plan PlanChange(Read read, AdminAccountState seen, AdminAccountState wanted)
    {
        ArgumentNullException.ThrowIfNull(read);
        ArgumentNullException.ThrowIfNull(seen);
        ArgumentNullException.ThrowIfNull(wanted);
        var tab = read.Tab;
        var current = tab.State;
        if (tab.EditingNote is { } note)
        {
            return Plan.Refused(AdminErrorCodes.ProtectedAccount, note, note);
        }

        var optionChanges = Delta(OptionBits, seen.Options, wanted.Options);
        var encryptionChanges = Delta(EncryptionBits, seen.Options, wanted.Options);
        if (OptionsFlags(read.Source) is null && (optionChanges.Count > 0 || seen.MustChangePassword != wanted.MustChangePassword))
        {
            return Plan.Refused(AdminErrorCodes.AccessDenied, UnreadableOptions, "userAccountControl can't be read");
        }
        var mustChange = seen.MustChangePassword != wanted.MustChangePassword;
        var expires = seen.AccountExpires != wanted.AccountExpires;
        var wantedHours = AccountRestrictions.NormalizeLogonHours(wanted.LogonHours);
        var hours = !string.Equals(AccountRestrictions.NormalizeLogonHours(seen.LogonHours), wantedHours, StringComparison.Ordinal);
        var workstations = !seen.Workstations.SequenceEqual(wanted.Workstations, StringComparer.Ordinal);
        var cannotChange = wanted.CannotChangePassword is { } wantedCannot && wantedCannot != seen.CannotChangePassword ? wantedCannot : (bool?)null;

        var parts = new List<(string Field, string Label)>();
        if (optionChanges.Count > 0)
        {
            parts.Add((AdminAccountFields.Options, "Account options"));
        }

        if (encryptionChanges.Count > 0)
        {
            parts.Add((AdminAccountFields.EncryptionTypes, "Kerberos AES support"));
        }

        if (mustChange)
        {
            parts.Add((AdminAccountFields.MustChangePassword, "\"User must change password at next logon\""));
        }

        if (expires)
        {
            parts.Add((AdminAccountFields.AccountExpires, "Account expiry"));
        }

        if (hours)
        {
            parts.Add((AdminAccountFields.LogonHours, "Logon hours"));
        }

        if (workstations)
        {
            parts.Add((AdminAccountFields.Workstations, "\"Log on to\""));
        }

        if (cannotChange is not null)
        {
            parts.Add((AdminAccountFields.CannotChangePassword, "\"User cannot change password\""));
        }

        if (parts.Count == 0)
        {
            return Plan.Refused(BrokerErrorCodes.InvalidRequest, "There's nothing to change.", "the change changes nothing");
        }

        foreach (var (field, label) in parts)
        {
            if (tab.Locked.TryGetValue(field, out var reason))
            {
                return Plan.Refused(AdminErrorCodes.NotEditable, $"{label} can't be changed here. {reason}", $"{field} isn't editable: {reason}");
            }
        }

        if (optionChanges.Any(change => change.Bit == UseDesKeyOnly && change.On))
        {
            return Plan.Refused(AdminErrorCodes.InvalidValue,
                "SHIP doesn't turn on Kerberos DES encryption types: DES is broken and Windows no longer uses it. Use AES instead.",
                "turning on USE_DES_KEY_ONLY is never allowed");
        }

        // The values the change ends with, on top of what's there now (someone may have changed other options meanwhile).
        // Turning off "Password never expires" makes a pwdLastSet of 0 count again, so must change is worked out from the
        // final flags rather than taken from the tab.
        var flags = tab.UserAccountControl;
        var finalFlags = DirectoryFlags.Combine(flags, optionChanges.Select(change => (change.Bit, change.On)));
        var finalMustChange = mustChange
            ? wanted.MustChangePassword
            : PasswordFlags.MustChange(read.Source.Values.Text(AdminAccountFields.MustChangePassword), unchecked((int)finalFlags));
        var finalCannot = cannotChange ?? current.CannotChangePassword ?? false;
        if (mustChange || cannotChange is not null || optionChanges.Any(change => change.Bit == DontExpirePassword))
        {
            if (finalMustChange && Has(finalFlags, DontExpirePassword))
            {
                return Plan.Refused(AdminErrorCodes.ConflictingOptions,
                    "\"User must change password at next logon\" doesn't work while \"Password never expires\" is on: Windows ignores it. Turn one of them off.",
                    "must change password together with password never expires");
            }

            // When pwdLastSet can't be read (hidden by the policy), SHIP can't tell whether a must change is pending, and with the
            // password expiring one would count: then denying the change, or not knowing whether it's denied, could strand them.
            var mustChangeUnknown = !mustChange && read.Source.Values.Text(AdminAccountFields.MustChangePassword) is null && !Has(finalFlags, DontExpirePassword);
            if (mustChangeUnknown && (finalCannot || (cannotChange is null && current.CannotChangePassword is null)))
            {
                return Plan.Refused(AdminErrorCodes.ConflictingOptions,
                    "SHIP can't read whether this user has to change their password at next logon, and they may not be allowed to change it, so it won't make this change here.",
                    "must change can't be read while changing the password may be denied");
            }

            // Permissions SHIP couldn't read may deny the change: then the user couldn't sign in either.
            if (finalMustChange && cannotChange is null && current.CannotChangePassword is null)
            {
                return Plan.Refused(AdminErrorCodes.ConflictingOptions,
                    "SHIP couldn't read this account's permissions, so it can't tell whether the user may change their password, and won't make them change it at next logon.",
                    "must change password while the permissions can't be read");
            }

            if (finalMustChange && finalCannot)
            {
                return Plan.Refused(AdminErrorCodes.ConflictingOptions,
                    "The user would have to change their password at next logon but wouldn't be allowed to, so they couldn't sign in. Turn one of them off.",
                    "must change password together with cannot change password");
            }
        }

        if (expires && (wanted.AccountExpires is not { } wantedExpiry || !AccountRestrictions.IsAccountExpires(wantedExpiry)))
        {
            return Invalid("Account expiry", "Choose never, or a date between 1980 and 9999.");
        }

        if (hours && wantedHours is not null && !AccountRestrictions.IsLogonHours(wantedHours))
        {
            return Invalid("Logon hours", "The hours didn't come through as a whole week.");
        }

        if (workstations && AccountRestrictions.WorkstationsProblem(wanted.Workstations) is { } problem)
        {
            return Invalid("\"Log on to\"", problem);
        }

        // What can't be merged with a change made meanwhile must still be what the admin saw.
        if ((expires && seen.AccountExpires != current.AccountExpires) ||
            (hours && !string.Equals(AccountRestrictions.NormalizeLogonHours(seen.LogonHours), AccountRestrictions.NormalizeLogonHours(current.LogonHours), StringComparison.Ordinal)) ||
            (workstations && !seen.Workstations.SequenceEqual(current.Workstations, StringComparer.Ordinal)))
        {
            return Plan.Refused(AdminErrorCodes.ChangedMeanwhile, "The account changed since you opened it. Reload and try again.", "a value to replace changed meanwhile");
        }

        var values = read.Source.Values;
        var modifications = new List<AdminModification>();
        if (optionChanges.Count > 0 && finalFlags != flags)
        {
            modifications.Add(new AdminModification(AdminAccountFields.Options, [Number(flags)], [Number(finalFlags)]));
        }

        if (encryptionChanges.Count > 0)
        {
            var encryption = tab.EncryptionTypes;
            var finalEncryption = DirectoryFlags.Combine(encryption ?? 0, encryptionChanges.Select(change => (change.Bit, change.On)));
            if (finalEncryption != encryption)
            {
                modifications.Add(new AdminModification(AdminAccountFields.EncryptionTypes, encryption is { } old ? [Number(old)] : [], [Number(finalEncryption)]));
            }
        }

        if (mustChange)
        {
            // pwdLastSet only takes 0 (must change) or -1 (now, so the password counts as just set).
            modifications.Add(new AdminModification(AdminAccountFields.MustChangePassword, [], [Number(wanted.MustChangePassword ? 0 : -1)], Replace: true));
        }

        if (expires)
        {
            modifications.Add(new AdminModification(AdminAccountFields.AccountExpires, values.Raw(AdminAccountFields.AccountExpires), [Number(wanted.AccountExpires!.Value)]));
        }

        if (hours)
        {
            modifications.Add(new AdminModification(AdminAccountFields.LogonHours, values.Raw(AdminAccountFields.LogonHours),
                wantedHours is null ? [] : [Convert.FromHexString(wantedHours)]));
        }

        if (workstations)
        {
            modifications.Add(new AdminModification(AdminAccountFields.Workstations, values.Raw(AdminAccountFields.Workstations),
                wanted.Workstations.Count == 0 ? [] : [Encoding.UTF8.GetBytes(string.Join(',', wanted.Workstations))]));
        }

        var changes = new List<string>();
        changes.AddRange(optionChanges.Concat(encryptionChanges).Select(change => $"{change.Name} {(change.On ? "on" : "off")}"));
        if (mustChange)
        {
            changes.Add($"must change password {(wanted.MustChangePassword ? "on" : "off")}");
        }

        if (cannotChange is { } cannot)
        {
            changes.Add($"cannot change password {(cannot ? "on" : "off")}");
        }

        changes.AddRange(new[] { (expires, "account expiry"), (hours, "logon hours"), (workstations, "log on to") }.Where(part => part.Item1).Select(part => part.Item2));
        var weakened = optionChanges
            .Where(change => Weakening.Any(weak => weak.Bit == change.Bit && weak.WeakWhenOn == change.On))
            .Select(change => $"{change.Name} {(change.On ? "on" : "off")}")
            .Concat(encryptionChanges.Where(change => !change.On).Select(change => $"{change.Name} off"))
            .ToList();

        // Someone may have set it the same way meanwhile; then there's nothing to write.
        var writeCannot = cannotChange is { } target && target != current.CannotChangePassword ? cannotChange : null;
        return new Plan(modifications, writeCannot, optionChanges.Count + encryptionChanges.Count > 0 || cannotChange is not null, changes, weakened, null);

        // The reason is logged, so it never repeats the value (a computer name, say).
        static Plan Invalid(string label, string message) => Plan.Refused(AdminErrorCodes.InvalidValue, $"{label}: {message}", $"a value for {label} doesn't fit");
    }

    private static List<(long Bit, string Name, bool On)> Delta((long Bit, string Name, Func<AdminAccountOptions, bool> Read)[] bits, AdminAccountOptions seen, AdminAccountOptions wanted) =>
        [.. bits.Where(bit => bit.Read(seen) != bit.Read(wanted)).Select(bit => (bit.Bit, bit.Name, bit.Read(wanted)))];


    private static bool Has(long value, long bit) => (value & bit) != 0;

    private static byte[] Number(long value) => Encoding.UTF8.GetBytes(value.ToString(CultureInfo.InvariantCulture));
}
