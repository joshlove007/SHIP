using System.Text;
using Ship.Channel;
using Ship.Portal.Queries;

namespace Ship.Portal.ImportExport;

/// <summary>What a column of an import file goes to.</summary>
public enum ImportTargetKind
{
    Ignore,

    /// <summary>For updates: the value that finds the object (its sAMAccountName, userPrincipalName or objectGUID).</summary>
    Key,
    Attribute,
    AddToGroups,
    RemoveFromGroups,
    Password,
}

/// <param name="Attribute">For <see cref="ImportTargetKind.Attribute"/>: the lDAPDisplayName.</param>
public sealed record ImportTarget(ImportTargetKind Kind, string? Attribute = null)
{
    public static ImportTarget Ignore { get; } = new(ImportTargetKind.Ignore);

    /// <summary>A stable value for a select list.</summary>
    public string Id => Kind == ImportTargetKind.Attribute ? "a:" + Attribute : Kind.ToString();

    public string Label(AdminImportMatch match) => Kind switch
    {
        ImportTargetKind.Ignore => "Don't import",
        ImportTargetKind.Key => $"Find the object by its {ImportMapping.MatchLabel(match)}",
        ImportTargetKind.AddToGroups => "Groups to join",
        ImportTargetKind.RemoveFromGroups => "Groups to leave",
        ImportTargetKind.Password => "Password",
        _ => ImportMapping.CreateFieldLabels.TryGetValue(Attribute!, out var label) ? $"{label} ({Attribute})" : Attribute!,
    };
}

/// <summary>
/// Mapping an import file's columns: what each can go to, a first guess from its heading (attribute names, and the words
/// people use: "First name", "Email", "Username"...), and the rows the broker previews. Groups in a cell are separated by
/// semicolons, vertical bars or line breaks.
/// </summary>
public static class ImportMapping
{
    /// <summary>A new user's names and description, as the New user wizard labels them.</summary>
    public static IReadOnlyDictionary<string, string> CreateFieldLabels { get; } = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
    {
        ["givenName"] = "First name",
        ["sn"] = "Last name",
        ["initials"] = "Initials",
        ["displayName"] = "Display name",
        ["cn"] = "Full name",
        ["sAMAccountName"] = "Pre-Windows 2000 name",
        ["userPrincipalName"] = "Sign-in name",
        ["mail"] = "Email",
        ["description"] = "Description",
    };

    private static readonly char[] GroupSeparators = [';', '|', '\n', '\r'];

    // Headings people write, without spaces, dashes or underscores and in lower case, and what they mean.
    private static readonly Dictionary<string, string> Aliases = new(StringComparer.Ordinal)
    {
        ["first"] = "givenName", ["firstname"] = "givenName", ["givenname"] = "givenName", ["forename"] = "givenName",
        ["last"] = "sn", ["lastname"] = "sn", ["surname"] = "sn", ["familyname"] = "sn", ["sn"] = "sn",
        ["initials"] = "initials", ["middleinitial"] = "initials",
        ["displayname"] = "displayName",
        ["fullname"] = "cn", ["name"] = "cn", ["cn"] = "cn", ["commonname"] = "cn",
        ["username"] = "sAMAccountName", ["samaccountname"] = "sAMAccountName", ["sam"] = "sAMAccountName", ["login"] = "sAMAccountName",
        ["logonname"] = "sAMAccountName", ["accountname"] = "sAMAccountName", ["prewindows2000name"] = "sAMAccountName",
        ["upn"] = "userPrincipalName", ["userprincipalname"] = "userPrincipalName", ["signinname"] = "userPrincipalName",
        ["email"] = "mail", ["mail"] = "mail", ["emailaddress"] = "mail",
        ["title"] = "title", ["jobtitle"] = "title",
        ["department"] = "department", ["dept"] = "department",
        ["company"] = "company", ["division"] = "division",
        ["office"] = "physicalDeliveryOfficeName", ["physicaldeliveryofficename"] = "physicalDeliveryOfficeName",
        ["phone"] = "telephoneNumber", ["telephone"] = "telephoneNumber", ["telephonenumber"] = "telephoneNumber", ["officephone"] = "telephoneNumber",
        ["mobile"] = "mobile", ["mobilephone"] = "mobile", ["cellphone"] = "mobile",
        ["description"] = "description",
        ["street"] = "streetAddress", ["streetaddress"] = "streetAddress", ["address"] = "streetAddress",
        ["city"] = "l", ["l"] = "l", ["state"] = "st", ["st"] = "st", ["province"] = "st",
        ["zip"] = "postalCode", ["zipcode"] = "postalCode", ["postcode"] = "postalCode", ["postalcode"] = "postalCode",
        ["employeeid"] = "employeeID", ["employeenumber"] = "employeeNumber",
        ["notes"] = "info", ["info"] = "info",
        ["website"] = "wWWHomePage", ["homepage"] = "wWWHomePage", ["wwwhomepage"] = "wWWHomePage",
    };

    private static readonly HashSet<string> JoinHeadings = new(StringComparer.Ordinal) { "groups", "addtogroups", "addgroups", "joingroups", "groupstojoin", "memberof" };
    private static readonly HashSet<string> LeaveHeadings = new(StringComparer.Ordinal) { "removefromgroups", "removegroups", "leavegroups", "groupstoleave" };
    private static readonly HashSet<string> PasswordHeadings = new(StringComparer.Ordinal) { "password", "initialpassword", "pwd" };

    public static string MatchLabel(AdminImportMatch match) => match switch
    {
        AdminImportMatch.UserPrincipalName => "sign-in name (userPrincipalName)",
        AdminImportMatch.ObjectGuid => "objectGUID",
        _ => "pre-Windows 2000 name (sAMAccountName)",
    };

    /// <summary>What a column may go to, for this kind of import and what the broker offers.</summary>
    public static List<ImportTarget> Targets(AdminImportMode mode, AdminImportExportOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        var targets = new List<ImportTarget> { ImportTarget.Ignore };
        if (mode == AdminImportMode.Update)
        {
            targets.Add(new ImportTarget(ImportTargetKind.Key));
        }
        else
        {
            targets.AddRange(CreateFieldLabels.Keys.Select(name => new ImportTarget(ImportTargetKind.Attribute, name)));
        }

        targets.AddRange(options.ImportAttributes
            .Where(name => mode == AdminImportMode.Update || !CreateFieldLabels.ContainsKey(name))
            .Order(StringComparer.OrdinalIgnoreCase)
            .Select(name => new ImportTarget(ImportTargetKind.Attribute, name)));
        targets.Add(new ImportTarget(ImportTargetKind.AddToGroups));
        if (mode == AdminImportMode.Update)
        {
            targets.Add(new ImportTarget(ImportTargetKind.RemoveFromGroups));
        }
        else if (options.AllowPasswordColumn)
        {
            targets.Add(new ImportTarget(ImportTargetKind.Password));
        }

        return targets;
    }

    private static readonly HashSet<string> PlaceHeadings = new(StringComparer.Ordinal) { "ou", "organizationalunit", "container", "path", "parentou", "targetou" };

    /// <summary>The headings of the columns that go nowhere.</summary>
    public static IReadOnlyList<string> LeftOut(IReadOnlyList<string> header, IReadOnlyList<ImportTarget> mapping)
    {
        ArgumentNullException.ThrowIfNull(header);
        ArgumentNullException.ThrowIfNull(mapping);
        return [.. header.Where((_, column) => column < mapping.Count && mapping[column].Kind == ImportTargetKind.Ignore)];
    }

    /// <summary>Whether one of these headings looks like it says where an account should go.</summary>
    public static bool NamesAPlace(IEnumerable<string> headings) =>
        headings.Any(heading => PlaceHeadings.Contains(new string([.. heading.Where(char.IsLetterOrDigit).Select(char.ToLowerInvariant)])));

    /// <summary>A first guess for every column, each target used once (the first column that fits gets it).</summary>
    public static List<ImportTarget> Guess(IReadOnlyList<string> header, AdminImportMode mode, AdminImportMatch match, IReadOnlyList<ImportTarget> targets)
    {
        ArgumentNullException.ThrowIfNull(header);
        ArgumentNullException.ThrowIfNull(targets);
        var used = new HashSet<string>(StringComparer.Ordinal);
        var guesses = new List<ImportTarget>();
        foreach (var heading in header)
        {
            var guess = GuessOne(heading, mode, match, targets);
            guesses.Add(guess.Kind != ImportTargetKind.Ignore && used.Add(guess.Id) ? guess : ImportTarget.Ignore);
        }

        return guesses;
    }

    private static ImportTarget GuessOne(string heading, AdminImportMode mode, AdminImportMatch match, IReadOnlyList<ImportTarget> targets)
    {
        var key = new string([.. heading.Where(char.IsLetterOrDigit).Select(char.ToLowerInvariant)]);
        ImportTarget? Offered(ImportTargetKind kind, string? attribute = null) =>
            targets.FirstOrDefault(target => target.Kind == kind && string.Equals(target.Attribute, attribute, StringComparison.OrdinalIgnoreCase));

        // An update finds objects by the column that holds what it matches by.
        var attribute = Aliases.GetValueOrDefault(key) ?? targets.FirstOrDefault(target => string.Equals(target.Attribute, heading.Trim(), StringComparison.OrdinalIgnoreCase))?.Attribute;
        if (mode == AdminImportMode.Update &&
            (match switch
            {
                AdminImportMatch.ObjectGuid => key is "objectguid" or "guid",
                AdminImportMatch.UserPrincipalName => attribute == "userPrincipalName",
                _ => attribute == "sAMAccountName",
            }))
        {
            return Offered(ImportTargetKind.Key) ?? ImportTarget.Ignore;
        }

        if (JoinHeadings.Contains(key))
        {
            return Offered(ImportTargetKind.AddToGroups) ?? ImportTarget.Ignore;
        }

        if (LeaveHeadings.Contains(key))
        {
            return Offered(ImportTargetKind.RemoveFromGroups) ?? ImportTarget.Ignore;
        }

        if (PasswordHeadings.Contains(key))
        {
            return Offered(ImportTargetKind.Password) ?? ImportTarget.Ignore;
        }

        return attribute is null ? ImportTarget.Ignore : Offered(ImportTargetKind.Attribute, attribute) ?? ImportTarget.Ignore;
    }

    /// <summary>
    /// The rows to preview from the file and the mapping (one target per column), or why the mapping can't be used: an
    /// update needs exactly one column to find objects by, and no target may be used twice.
    /// </summary>
    public static (List<AdminImportRow> Rows, string? Problem) Rows(CsvFile file, IReadOnlyList<ImportTarget> mapping, AdminImportMode mode)
    {
        ArgumentNullException.ThrowIfNull(file);
        ArgumentNullException.ThrowIfNull(mapping);
        if (mapping.Count != file.Header.Count)
        {
            return ([], "Map every column first.");
        }

        var chosen = mapping.Where(target => target.Kind != ImportTargetKind.Ignore).ToList();
        if (chosen.GroupBy(target => target.Id).FirstOrDefault(group => group.Count() > 1) is { } twice)
        {
            return ([], $"Two columns go to {twice.First().Label(AdminImportMatch.SamAccountName)}. Choose one.");
        }

        var key = mapping.ToList().FindIndex(target => target.Kind == ImportTargetKind.Key);
        if (mode == AdminImportMode.Update && key < 0)
        {
            return ([], "Choose the column that finds each object.");
        }

        if (chosen.All(target => target.Kind == ImportTargetKind.Key))
        {
            return ([], "Choose at least one column to import.");
        }

        if (chosen.Count(target => target.Kind == ImportTargetKind.Attribute) > AdminImportPreviewRequest.MaxColumns)
        {
            return ([], $"At most {AdminImportPreviewRequest.MaxColumns} columns can go to attributes in one import.");
        }

        var rows = new List<AdminImportRow>();
        foreach (var record in file.Records)
        {
            var values = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            List<string>? join = null;
            List<string>? leave = null;
            string? password = null;
            for (var i = 0; i < mapping.Count; i++)
            {
                var cell = record.Cells[i];
                switch (mapping[i].Kind)
                {
                    case ImportTargetKind.Attribute:
                        values[mapping[i].Attribute!] = cell.Trim();
                        break;
                    case ImportTargetKind.AddToGroups:
                        join = Groups(cell);
                        break;
                    case ImportTargetKind.RemoveFromGroups:
                        leave = Groups(cell);
                        break;
                    case ImportTargetKind.Password:
                        password = cell.Length > 0 ? cell : null;
                        break;
                }
            }

            rows.Add(new AdminImportRow(record.Line, key >= 0 ? record.Cells[key].Trim() : null, values, join, leave, password));
        }

        return (rows, null);
    }

    /// <summary>
    /// What the mapping table shows of a column: its first value, or nothing for a column that goes to the password or looks
    /// like it holds passwords (whether or not passwords may be imported), so the page never shows one.
    /// </summary>
    public static string Sample(CsvFile file, int column, ImportTarget target)
    {
        ArgumentNullException.ThrowIfNull(file);
        ArgumentNullException.ThrowIfNull(target);
        var key = new string([.. file.Header[column].Where(char.IsLetterOrDigit).Select(char.ToLowerInvariant)]);
        if (target.Kind == ImportTargetKind.Password || PasswordHeadings.Contains(key) || key.Contains("password", StringComparison.Ordinal) ||
            key.Contains("passwd", StringComparison.Ordinal) || key.Contains("pwd", StringComparison.Ordinal) || key.Contains("secret", StringComparison.Ordinal))
        {
            return "(hidden)";
        }

        return file.Records.Select(record => record.Cells[column]).FirstOrDefault(cell => cell.Length > 0) is { } value
            ? value.Length > 40 ? value[..40] + "…" : value
            : "(empty)";
    }

    /// <summary>
    /// Whether the rows fit in one preview request: a channel message holds at most 16 MiB, and JSON may write a character
    /// as six bytes, so the rows are measured as they'd be sent, with room to spare.
    /// </summary>
    public static bool FitsOneRequest(IReadOnlyList<AdminImportRow> rows)
    {
        ArgumentNullException.ThrowIfNull(rows);
        return System.Text.Json.JsonSerializer.SerializeToUtf8Bytes(rows, ChannelProtocol.JsonOptions).LongLength <= MaxRequestBytes;
    }

    /// <summary>The most a preview's rows may take as JSON, well under a channel message's 16 MiB.</summary>
    public const long MaxRequestBytes = 12L * 1024 * 1024;

    public static List<string> Groups(string cell)
    {
        ArgumentNullException.ThrowIfNull(cell);
        return [.. cell.Split(GroupSeparators, StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries).Distinct(StringComparer.OrdinalIgnoreCase)];
    }

    /// <summary>
    /// The results as a CSV file (formula-safe, with a byte order mark for Excel): every row of the preview, with what
    /// happened to it when it was applied, and the new passwords only when <paramref name="passwords"/> says so.
    /// </summary>
    public static string Report(IEnumerable<AdminImportPreviewRow> rows, IReadOnlyDictionary<int, AdminImportOutcome> outcomes, bool passwords)
    {
        ArgumentNullException.ThrowIfNull(rows);
        ArgumentNullException.ThrowIfNull(outcomes);
        var text = new StringBuilder("\uFEFF");
        void Line(IEnumerable<string?> cells) => text.AppendJoin(',', cells.Select(QueryCsv.Escape)).Append("\r\n");
        Line(passwords ? ["Line", "Result", "Object", "Object ID", "Details", "New password"] : ["Line", "Result", "Object", "Object ID", "Details"]);
        foreach (var row in rows.OrderBy(row => row.Line))
        {
            var line = row.Line.ToString(System.Globalization.CultureInfo.InvariantCulture);
            string?[] cells = outcomes.GetValueOrDefault(row.Line) is { } outcome
                ? [line, StateLabel(outcome.State), outcome.Target ?? row.Target, (outcome.TargetId ?? row.TargetId)?.ToString("D"), outcome.Message]
                : row.Action switch
                {
                    AdminImportRowAction.Skip => [line, "Skipped", row.Target, row.TargetId?.ToString("D"), row.Problem],
                    AdminImportRowAction.NoChange => [line, "Already that way", row.Target, row.TargetId?.ToString("D"), null],
                    _ => [line, "Not applied", row.Target, row.TargetId?.ToString("D"), string.Join("; ", row.Changes)],
                };
            Line(passwords ? [.. cells, outcomes.GetValueOrDefault(row.Line)?.NewPassword] : cells);
        }

        return text.ToString();
    }

    public static string StateLabel(AdminImportOutcomeState state) => state switch
    {
        AdminImportOutcomeState.Done => "Done",
        AdminImportOutcomeState.PartlyDone => "Partly done",
        AdminImportOutcomeState.NoChange => "Already that way",
        AdminImportOutcomeState.Skipped => "Skipped",
        _ => "Failed",
    };
}
