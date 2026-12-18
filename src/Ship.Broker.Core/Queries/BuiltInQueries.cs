using Ship.Broker.Core.Admin;
using Ship.Broker.Core.DirectoryText;
using Ship.Channel;

namespace Ship.Broker.Core.Queries;

/// <summary>
/// The built-in query pack. Each one is a fixed filter built here, with an explanation of why it matters; the portal can
/// only pick one and give its parameters (checked against their ranges), never a filter of its own.
/// </summary>
internal static class BuiltInQueries
{
    private const string Users = "(&(objectCategory=person)(objectClass=user))";
    private const string Computers = "(objectCategory=computer)";
    private const string Groups = "(objectCategory=group)";
    private const string Enabled = "(!(userAccountControl:" + QueryText.BitAnd + ":=2))";
    private const string NotDomainController = "(!(userAccountControl:" + QueryText.BitAnd + ":=8192))";
    private const string NotCritical = "(!(isCriticalSystemObject=TRUE))";

    private const long AccountDisabled = 0x2;
    private const long PasswordNotRequired = 0x20;
    private const long ReversibleEncryption = 0x80;
    private const long PasswordNeverExpires = 0x10000;
    private const long TrustedForDelegation = 0x80000;
    private const long NoPreauthentication = 0x400000;
    private const long LockedOutComputed = 0x10;

    private const string Accounts = "Accounts";
    private const string Security = "Security";
    private const string GroupsCategory = "Groups";
    private const string ComputersCategory = "Computers";

    /// <summary>lastLogonTimestamp only replicates every 9 to 14 days, so a shorter window would list people who did sign in.</summary>
    private const int MinStaleDays = 15;

    // Windows versions without security updates as of December 2026: Windows 10 (except LTSC) and older, Windows Server
    // 2012 R2 and older. Windows Server 2016 is supported until January 2027.
    private static readonly string[] UnsupportedSystems =
    [
        "Windows NT*", "Windows 2000*", "Windows XP*", "Windows Vista*", "Windows 7*", "Windows 8*", "Windows 10*",
        "Windows Server 2003*", "Windows Server 2008*", "Windows Server\u00AE 2008*", "Windows Server 2012*",
    ];

    private static AdminQueryParameter DaysParameter(string label, int value, int min, string? help = null) =>
        new("days", label, AdminQueryParameterType.Days, value.ToString(System.Globalization.CultureInfo.InvariantCulture), min, 3650, help);

    public static IReadOnlyList<BuiltInQuery> All { get; } =
    [
        new("locked-out-users", "Locked-out users", Accounts,
            "Accounts locked after too many wrong passwords. Unlock the ones you've confirmed with their owner; many lockouts at once can mean someone is guessing passwords.",
            AdminQueryObjectKind.Users, [], ["lockoutTime", "msDS-User-Account-Control-Computed"],
            _ => $"(&{Users}(lockoutTime>=1))",
            [_ => FileTimeColumn("Locked out since", "lockoutTime")],
            // lockoutTime stays set after the lockout duration passes; Active Directory's computed flag says whether it still applies.
            Keep: (entry, _) => entry.Number("msDS-User-Account-Control-Computed") is not { } computed || (computed & LockedOutComputed) != 0),

        new("disabled-users", "Disabled users", Accounts,
            "Disabled accounts can't sign in, but they keep their group memberships and can be turned back on. Review them now and then and remove the ones nobody needs.",
            AdminQueryObjectKind.Users, [], ["userAccountControl"],
            _ => $"(&{Users}{QueryText.Flag(AccountDisabled)})",
            [_ => GeneralizedColumn("Changed", "whenChanged")]),

        new("password-expiring", "Passwords expiring soon", Accounts,
            "People whose password expires within the next few days, so you can remind them before email, VPN or Wi-Fi stops working. Uses each account's own password policy where Active Directory reports it.",
            AdminQueryObjectKind.Users, [DaysParameter("Expires within (days)", 14, 1)],
            ["userAccountControl", "pwdLastSet", "msDS-UserPasswordExpiryTimeComputed"],
            _ => $"(&{Users}{Enabled}(!{QueryText.Flag(PasswordNeverExpires)})(pwdLastSet>=1))",
            [context => new CompiledColumn(new AdminQueryColumn("Password expires", AdminQueryColumnType.Date), [],
                entry => QueryText.Date(PasswordExpiry(entry, context)))],
            Keep: (entry, context) => PasswordExpiry(entry, context) is { } expires && expires > context.Now && expires <= context.Now.AddDays(context.Days("days")),
            NeedsPasswordAge: true),

        new("password-never-expires", "Passwords that never expire", Accounts,
            "These passwords never have to change. That can be right for a few service accounts, but for people it means a leaked password keeps working for good.",
            AdminQueryObjectKind.Users, [], ["userAccountControl"],
            _ => $"(&{Users}{QueryText.Flag(PasswordNeverExpires)})",
            [_ => FileTimeColumn("Password last set", "pwdLastSet")]),

        new("never-signed-in", "Users who never signed in", Accounts,
            "Enabled accounts with no recorded sign-in, created a while ago: often leftovers from onboarding that nobody used. Active Directory records sign-ins only roughly (lastLogonTimestamp is updated every 9 to 14 days), so someone who signed in for the first time very recently can still show up.",
            AdminQueryObjectKind.Users, [DaysParameter("Created at least this many days ago", 30, 0)],
            ["userAccountControl", "lastLogonTimestamp", "whenCreated"],
            context => $"(&{Users}{Enabled}(!(lastLogonTimestamp=*))(whenCreated<={context.GeneralizedDaysAgo(context.Days("days"))}))",
            [_ => GeneralizedColumn("Created", "whenCreated")]),

        new("stale-users", "Inactive users", Accounts,
            "Enabled accounts nobody has signed in to for a long time. Unused accounts are easy to take over unnoticed; disable them, and delete them later. lastLogonTimestamp replicates only every 9 to 14 days, so the shortest window is 15 days.",
            AdminQueryObjectKind.Users, [DaysParameter("No sign-in for (days)", 90, MinStaleDays)],
            ["userAccountControl", "lastLogonTimestamp"],
            context => $"(&{Users}{Enabled}(lastLogonTimestamp<={context.FileTimeDaysAgo(context.Days("days"))}))",
            [_ => FileTimeColumn("Last sign-in (approximate)", "lastLogonTimestamp")]),

        new("admin-count", "Protected accounts and groups (adminCount=1)", Security,
            "Objects that are, or once were, in a protected group such as Domain Admins. Active Directory locks down their permissions and doesn't undo that when they leave the group, so former admins show up here too. Check each one still needs it.",
            null, [], ["adminCount"],
            _ => "(&(adminCount=1)(|(objectCategory=person)(objectCategory=group)(objectCategory=computer)))",
            [_ => GeneralizedColumn("Changed", "whenChanged")]),

        new("kerberoastable", "Kerberoastable users", Security,
            "User accounts with a service principal name. Anyone in the domain can ask for a service ticket for them and try to crack the password offline, so they need long random passwords, or a group managed service account instead.",
            AdminQueryObjectKind.Users, [], ["servicePrincipalName", "sAMAccountName"],
            _ => $"(&{Users}(servicePrincipalName=*)(!(sAMAccountName=krbtgt)))",
            [_ => ListColumn("Service principal names", "servicePrincipalName"), _ => FileTimeColumn("Password last set", "pwdLastSet")]),

        new("asrep-roastable", "AS-REP roastable users", Security,
            "Accounts that don't require Kerberos pre-authentication. Anyone can ask for data encrypted with their password and try to crack it offline. Turn the setting off unless an old system really needs it.",
            AdminQueryObjectKind.Users, [], ["userAccountControl"],
            _ => $"(&{Users}{QueryText.Flag(NoPreauthentication)})",
            [_ => FileTimeColumn("Password last set", "pwdLastSet")]),

        new("unconstrained-delegation", "Unconstrained delegation", Security,
            "Accounts and computers (other than domain controllers) trusted for unconstrained delegation keep the Kerberos tickets of everyone who connects to them. Whoever takes one over can act as those people, admins included. Use constrained delegation instead.",
            null, [], ["userAccountControl"],
            _ => $"(&(|{Users}{Computers}){QueryText.Flag(TrustedForDelegation)}{NotDomainController})",
            [_ => FileTimeColumn("Last sign-in (approximate)", "lastLogonTimestamp")]),

        new("password-not-required", "Password not required", Security,
            "Accounts flagged so they may have an empty password, whatever the domain's password policy says. Clear the flag and make sure each one has a real password.",
            AdminQueryObjectKind.Users, [], ["userAccountControl"],
            _ => $"(&{Users}{QueryText.Flag(PasswordNotRequired)})",
            [_ => FileTimeColumn("Password last set", "pwdLastSet")]),

        new("reversible-encryption", "Passwords stored with reversible encryption", Security,
            "Active Directory keeps these passwords in a form that can be turned back into the password itself. Turn the setting off, then have each person change their password.",
            AdminQueryObjectKind.Users, [], ["userAccountControl"],
            _ => $"(&{Users}{QueryText.Flag(ReversibleEncryption)})",
            [_ => FileTimeColumn("Password last set", "pwdLastSet")]),

        new("empty-groups", "Empty groups", GroupsCategory,
            "Groups with no members, often left over from old projects. Windows doesn't list primary group members (such as everyone in Domain Users), so check a group isn't someone's primary group before deleting it.",
            AdminQueryObjectKind.Groups, [], ["member", "isCriticalSystemObject"],
            _ => $"(&{Groups}(!(member=*)){NotCritical})",
            [_ => GeneralizedColumn("Changed", "whenChanged")]),

        new("groups-without-owner", "Groups without an owner", GroupsCategory,
            "Groups with nobody named as managing them (managedBy). Someone should own each group, to decide who belongs in it and when it can go.",
            AdminQueryObjectKind.Groups, [], ["managedBy", "isCriticalSystemObject"],
            _ => $"(&{Groups}(!(managedBy=*)){NotCritical})",
            [_ => GeneralizedColumn("Created", "whenCreated")]),

        new("stale-computers", "Inactive computers", ComputersCategory,
            "Enabled computers that haven't signed in to the domain for a long time (or never did), usually retired or rebuilt machines. Their accounts still work, so disable them, and delete them later. lastLogonTimestamp replicates only every 9 to 14 days.",
            AdminQueryObjectKind.Computers, [DaysParameter("No sign-in for (days)", 90, MinStaleDays)],
            ["userAccountControl", "lastLogonTimestamp", "whenCreated"],
            context => $"(&{Computers}{Enabled}{NotDomainController}(|(lastLogonTimestamp<={context.FileTimeDaysAgo(context.Days("days"))})" +
                $"(&(!(lastLogonTimestamp=*))(whenCreated<={context.GeneralizedDaysAgo(context.Days("days"))}))))",
            [_ => FileTimeColumn("Last sign-in (approximate)", "lastLogonTimestamp"), _ => TextColumn("Operating system", "operatingSystem")]),

        new("unsupported-os", "Computers on an unsupported operating system", ComputersCategory,
            "Enabled computers whose Windows version no longer gets security updates (as of December 2026: Windows 10 and older, except LTSC editions, and Windows Server 2012 R2 and older). Upgrade or retire them.",
            AdminQueryObjectKind.Computers, [], ["userAccountControl", "operatingSystem"],
            _ => $"(&{Computers}{Enabled}(|{string.Concat(UnsupportedSystems.Select(system => $"(operatingSystem={system})"))})(!(operatingSystem=*LTSC*)))",
            [_ => TextColumn("Operating system", "operatingSystem"), _ => TextColumn("Version", "operatingSystemVersion"),
             _ => FileTimeColumn("Last sign-in (approximate)", "lastLogonTimestamp")]),

        new("computers-by-os", "Computers by operating system", ComputersCategory,
            "Computers whose reported operating system contains the text you give, for example \"Windows 11\" or \"Server 2016\", to plan upgrades.",
            AdminQueryObjectKind.Computers,
            [new AdminQueryParameter("os", "Operating system contains", AdminQueryParameterType.Text, "Windows Server", 1, 64)],
            ["operatingSystem"],
            context => $"(&{Computers}(operatingSystem=*{LdapFilter.Escape(context.Text("os"))}*))",
            [_ => TextColumn("Operating system", "operatingSystem"), _ => TextColumn("Version", "operatingSystemVersion"),
             _ => FileTimeColumn("Last sign-in (approximate)", "lastLogonTimestamp")]),
    ];

    public static BuiltInQuery? Find(string id) => All.FirstOrDefault(query => string.Equals(query.Id, id, StringComparison.Ordinal));

    /// <summary>
    /// When the password expires: what Active Directory computes for the account (its own fine-grained policy included), or
    /// pwdLastSet plus the domain's maximum age where that isn't readable. Null when it doesn't expire or must change now.
    /// </summary>
    private static DateTimeOffset? PasswordExpiry(AdminEntry entry, QueryContext context)
    {
        if (entry.Has("msDS-UserPasswordExpiryTimeComputed"))
        {
            return AdminObjectText.FileTime(entry.Number("msDS-UserPasswordExpiryTimeComputed"));
        }

        return context.MaxPasswordAge is { } age && AdminObjectText.FileTime(entry.Number("pwdLastSet")) is { } set ? set + age : null;
    }

    private static CompiledColumn FileTimeColumn(string label, string attribute) =>
        new(new AdminQueryColumn(label, AdminQueryColumnType.Date), [attribute], entry => QueryText.FileTimeCell(entry, attribute));

    private static CompiledColumn GeneralizedColumn(string label, string attribute) =>
        new(new AdminQueryColumn(label, AdminQueryColumnType.Date), [attribute], entry => QueryText.GeneralizedCell(entry, attribute));

    private static CompiledColumn TextColumn(string label, string attribute) =>
        new(new AdminQueryColumn(label, AdminQueryColumnType.Text), [attribute], entry => entry.Text(attribute));

    private static CompiledColumn ListColumn(string label, string attribute) =>
        new(new AdminQueryColumn(label, AdminQueryColumnType.Text), [attribute], entry => QueryText.ListCell(entry, attribute));
}
