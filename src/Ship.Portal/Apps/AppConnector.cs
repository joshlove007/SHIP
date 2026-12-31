using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using Ship.Channel;
using Ship.Portal.Broker;

namespace Ship.Portal.Apps;

/// <summary>A new read-only LDAP bind account for one app. The password is only ever in this object, shown once.</summary>
/// <param name="Account">The account as the directory has it (its DN is the bind DN).</param>
/// <param name="BaseDn">The domain's DN, where the app searches.</param>
/// <param name="Notes">Things to tell the admin, such as a group the account couldn't be put in.</param>
internal sealed record ConnectedApp(string AppName, AdminObjectSummary Account, string BaseDn, string Password, IReadOnlyList<string> Notes)
{
    public string BindDn => Account.DistinguishedName;

    // Never the password: this ends up in logs and exception messages.
    public override string ToString() => $"{nameof(ConnectedApp)} {{ App = {AppName}, Account = {Account.SamAccountName} }}";
}

/// <summary>What <see cref="AppConnector.CreateAsync"/> did: the new account, or why not, and what was made on the way.</summary>
internal sealed record ConnectOutcome(ConnectedApp? App, string? ErrorCode, string? ErrorMessage, IReadOnlyList<string> Made)
{
    public static ConnectOutcome Failed(string? code, string? message, IReadOnlyList<string> made) => new(null, code, message, made);
}

/// <summary>
/// "Connect an app": makes a read-only bind account for an LDAP app through the broker's ordinary create calls, so the
/// admin's own rights, recent sign-in and the password rules all apply. The account is a plain user (which can read the
/// directory like any user and change nothing), in its own OU and group so it's easy to see and to remove.
/// </summary>
internal sealed class AppConnector(AdminClient admin)
{
    public const string OuName = "SHIP Apps";
    public const string GroupName = "SHIP App Readers";
    public const string GroupSam = "ship-app-readers";
    public const int MaxAppNameLength = 40;

    private const string AccountPrefix = "app-";

    // The directory's limit on a sAMAccountName.
    private const int MaxSamLength = 20;

    // No quotes, backslashes, % or & that an app's form or config file might treat specially.
    private const string Lower = "abcdefghijkmnopqrstuvwxyz";
    private const string Upper = "ABCDEFGHJKLMNPQRSTUVWXYZ";
    private const string Digits = "23456789";
    private const string Symbols = "-_.+=";
    private const int PasswordLength = 32;

    /// <summary>The account name for an app ("Jellyfin" becomes <c>app-jellyfin</c>), or null when nothing usable is left of it.</summary>
    public static string? AccountName(string? appName)
    {
        var slug = new StringBuilder();
        foreach (var c in (appName ?? string.Empty).Trim().ToLowerInvariant())
        {
            if (c is (>= 'a' and <= 'z') or (>= '0' and <= '9'))
            {
                slug.Append(c);
            }
            else if (slug.Length > 0 && slug[^1] != '-' && c is ' ' or '-' or '_' or '.')
            {
                slug.Append('-');
            }
        }

        var text = slug.ToString().Trim('-');
        if (text.Length > MaxSamLength - AccountPrefix.Length)
        {
            text = text[..(MaxSamLength - AccountPrefix.Length)].TrimEnd('-');
        }

        return text.Length == 0 ? null : AccountPrefix + text;
    }

    /// <summary>What's wrong with the app's name, or null.</summary>
    public static string? NameProblem(string? appName) =>
        string.IsNullOrWhiteSpace(appName) ? "Enter the app's name, for example Jellyfin."
        : appName.Trim().Length > MaxAppNameLength ? $"Keep the name to {MaxAppNameLength} characters."
        : appName.Any(char.IsControl) ? "Use plain text, on one line."
        : AccountName(appName) is null ? "Use at least one letter or digit."
        : null;

    /// <summary>A random password of 32 characters with every kind of character, from the system's generator.</summary>
    public static string GeneratePassword()
    {
        var all = Lower + Upper + Digits + Symbols;
        var chars = new List<char>(PasswordLength) { Pick(Lower), Pick(Upper), Pick(Digits), Pick(Symbols) };
        while (chars.Count < PasswordLength)
        {
            chars.Add(Pick(all));
        }

        // A Fisher-Yates shuffle, so the first four aren't always one of each kind.
        for (var i = chars.Count - 1; i > 0; i--)
        {
            var j = RandomNumberGenerator.GetInt32(i + 1);
            (chars[i], chars[j]) = (chars[j], chars[i]);
        }

        return new string([.. chars]);

        static char Pick(string from) => from[RandomNumberGenerator.GetInt32(from.Length)];
    }

    /// <summary>
    /// Makes the account: the OU and group first when they aren't there yet (and are reused for the next app), then the user,
    /// enabled, with a generated password that never expires, in the group. Anything made before a failure is listed in
    /// <see cref="ConnectOutcome.Made"/> so a retry isn't a surprise.
    /// </summary>
    public async Task<ConnectOutcome> CreateAsync(ClaimsPrincipal user, string appName, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(user);
        if (NameProblem(appName) is { } problem || AccountName(appName) is not { } sam)
        {
            return ConnectOutcome.Failed(AdminCreateErrorCodes.InvalidFields, NameProblem(appName), []);
        }

        var made = new List<string>();
        var domain = await admin.GetChildrenAsync(user, null, true, false, OuName, 0, AdminChildrenRequest.DefaultPageSize, cancellationToken);
        if (domain.Value?.Parent is not { } root)
        {
            return ConnectOutcome.Failed(domain.ErrorCode, domain.ErrorMessage, made);
        }

        // The broker knows the OU and group by objectGUID, so ones it already recorded are used whatever they're called now.
        var recorded = await admin.RecordAppAccountsAsync(user, cancellationToken);
        if (recorded.Value is not { } known)
        {
            return ConnectOutcome.Failed(recorded.ErrorCode, recorded.ErrorMessage, made);
        }

        var ouId = known.Ou;
        if (ouId is null)
        {
            var ou = await EnsureAsync(
                () => FindAsync(user, root.Id, true, OuName, AdminObjectKind.OrganizationalUnit, cancellationToken),
                () => admin.CreateAsync(user, new AdminCreateRequest(new SessionRequest(string.Empty, string.Empty), AdminNewObjectKind.OrganizationalUnit, root.Id.ToString("D"), OuName,
                    Description: "Accounts SHIP made for apps that read the directory over LDAP.", Ou: new AdminNewOu()), cancellationToken),
                $"{OuName} (OU)", made);
            if (ou.Item is not { } ouItem)
            {
                return ConnectOutcome.Failed(ou.ErrorCode, ou.ErrorMessage, made);
            }

            ouId = ouItem.Id;
        }

        var groupId = known.Group;
        if (groupId is null)
        {
            var group = await EnsureAsync(
                () => FindAsync(user, ouId.Value, false, GroupName, AdminObjectKind.Group, cancellationToken),
                () => admin.CreateAsync(user, new AdminCreateRequest(new SessionRequest(string.Empty, string.Empty), AdminNewObjectKind.Group, ouId.Value.ToString("D"), GroupName,
                    Description: "Every read-only app account SHIP made. Use it in an app's LDAP filter to limit who can bind. Members can't sign in to SHIP, so put no people in it.",
                    Group: new AdminNewGroup(GroupSam, AdminNewGroupScope.Global, true)), cancellationToken),
                $"{GroupName} (group)", made);
            if (group.Item is not { } groupItem)
            {
                return ConnectOutcome.Failed(group.ErrorCode, group.ErrorMessage, made);
            }

            groupId = groupItem.Id;
        }

        // Before any account exists: one in an OU or group the broker doesn't know could sign in to SHIP.
        if (known.Ou != ouId || known.Group != groupId)
        {
            recorded = await admin.RecordAppAccountsAsync(user, cancellationToken);
            if (recorded.Value is not { } now || now.Ou != ouId || now.Group != groupId)
            {
                return ConnectOutcome.Failed(recorded.ErrorCode,
                    recorded.ErrorMessage ?? "SHIP Apps and SHIP App Readers must be the OU at the top of the domain and the group in it. Nothing else was made.", made);
            }
        }

        var options = await admin.GetCreateOptionsAsync(user, AdminNewObjectKind.User, ouId.Value, cancellationToken);
        if (options.Value is not { ParentProblem: null, UpnSuffixes: [var suffix, ..] })
        {
            return ConnectOutcome.Failed(options.ErrorCode ?? AdminCreateErrorCodes.WrongContainer, options.ErrorMessage ?? options.Value?.ParentProblem, made);
        }

        var password = GeneratePassword();
        var display = $"App: {appName.Trim()}";
        var request = new AdminCreateRequest(
            new SessionRequest(string.Empty, string.Empty),
            AdminNewObjectKind.User,
            ouId.Value.ToString("D"),
            display,
            Description: $"Read-only LDAP bind account for {appName.Trim()} (made by SHIP).",
            User: new AdminNewUser("App", null, appName.Trim(), display, sam, suffix, sam, null, password, MustChangePassword: false, PasswordNeverExpires: true, Disabled: false),
            MemberOf: [groupId.Value.ToString("D")]);
        var created = await admin.CreateAsync(user, request, cancellationToken);
        if (created.Value is not { } result)
        {
            return ConnectOutcome.Failed(created.ErrorCode, created.ErrorMessage, made);
        }

        var notes = new List<string>(result.Notes);
        notes.AddRange(result.Groups.Where(outcome => !outcome.Done)
            .Select(outcome => $"The account couldn't be added to {outcome.Name}: {outcome.ErrorMessage ?? "the directory refused it"}. Add it by hand if you want it there."));
        return new ConnectOutcome(new ConnectedApp(appName.Trim(), result.Created, root.DistinguishedName, password, notes), null, null, made);
    }

    private async Task<AdminObjectSummary?> FindAsync(ClaimsPrincipal user, Guid parent, bool containersOnly, string name, AdminObjectKind kind, CancellationToken cancellationToken)
    {
        var list = await admin.GetChildrenAsync(user, parent, containersOnly, false, name, 0, AdminChildrenRequest.DefaultPageSize, cancellationToken);
        return list.Value?.Items.FirstOrDefault(item => item.Kind == kind && string.Equals(item.Name, name, StringComparison.OrdinalIgnoreCase));
    }

    private static async Task<(AdminObjectSummary? Item, string? ErrorCode, string? ErrorMessage)> EnsureAsync(
        Func<Task<AdminObjectSummary?>> find, Func<Task<BrokerResult<AdminCreateResult>>> create, string label, List<string> made)
    {
        if (await find() is { } existing)
        {
            return (existing, null, null);
        }

        var created = await create();
        if (created.Value is { } result)
        {
            made.Add(label);
            return (result.Created, null, null);
        }

        // Someone else made it a moment ago: use theirs.
        if (created.ErrorCode == AdminCreateErrorCodes.NameTaken && await find() is { } raced)
        {
            return (raced, null, null);
        }

        return (null, created.ErrorCode, created.ErrorMessage);
    }
}
