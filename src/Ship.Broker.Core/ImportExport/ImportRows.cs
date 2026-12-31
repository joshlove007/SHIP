using Ship.Broker.Core.Admin;
using Ship.Broker.Core.AdminCreate;
using Ship.Broker.Core.DirectoryText;
using Ship.Broker.Core.Operations;
using Ship.Broker.Core.PasswordQuality;
using Ship.Broker.Core.Queries;
using Ship.Channel;
using Ship.Core.Naming;

namespace Ship.Broker.Core.ImportExport;

/// <summary>
/// What each row of an import would do, read and checked as the admin; nothing changes. The preview runs this for every
/// row, and applying runs it again for each row first, so a row is applied only while it would still do what the preview
/// showed. The console's rules apply to every row: never the admin's own account, critical objects or (with
/// <see cref="AdminPolicy.AllowProtectedAccounts"/> off) protected ones; only attributes the policy lets imports set, that
/// aren't hidden or read-only, with values checked against their syntax the way the All attributes tab checks them; new users
/// checked the way the New user wizard checks them (names, the template, the container); groups that resolve to exactly one
/// group the admin may change.
/// </summary>
internal sealed class ImportRows(
    AdminGate gate, AdminObjects objects, AdminAttributeSheets sheets, AdminSchemaCache schemaCache, AdminTemplates templates,
    IAdminCreateDirectory createDirectory, IQueryDirectory directory, AdminPasswordScreen passwords, AdminGroupRoutes routes, AppAccountGuard appAccounts)
{
    private const int ShownValueLength = 80;
    private const int MaxKeyLength = 1024;
    private const int MaxGroupNameLength = 256;
    private const int MaxSamAccountNameLength = 20;

    private static readonly string[] UserClasses = ["top", "person", "organizationalPerson", "user"];

    /// <summary>A new user's names and description, which the New user wizard sets; every other column is an attribute.</summary>
    public static IReadOnlySet<string> CreateFields { get; } = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
    {
        "cn", "givenName", "sn", "initials", "displayName", "sAMAccountName", "userPrincipalName", "mail", "description",
    };

    /// <summary>Checks the import's options and columns, and reads what they name, as the admin. A refusal refuses every row.</summary>
    public async Task<(ImportSetup? Setup, (string Code, string Message, string Reason)? Refusal)> PrepareAsync(
        AdminSession admin, ImportExportPolicy policy, ImportOptions options, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(admin);
        ArgumentNullException.ThrowIfNull(policy);
        ArgumentNullException.ThrowIfNull(options);
        var kinds = policy.Kinds;
        var schema = await schemaCache.GetAsync(admin.Account, cancellationToken);
        if (schema.ClassCount == 0)
        {
            throw new InvalidOperationException("The directory schema couldn't be read.");
        }

        // A new user's names skip the allow-list (the New user wizard sets them), but never the policy's hidden and read-only lists.
        foreach (var column in options.Columns)
        {
            if (objects.Rules.NeverRead.Contains(column) || ExportAttributes.IsSecretByName(column))
            {
                return (null, (AdminImportExportErrorCodes.AttributeRefused, $"{column} is a secret, or hidden by the broker policy, so it's never imported.", $"{column} can't be imported"));
            }

            if (gate.Policy.ReadOnly.Contains(column))
            {
                return (null, (AdminImportExportErrorCodes.AttributeRefused, $"{column} is read-only in the broker policy.", $"{column} can't be imported"));
            }
        }

        var attributes = options.Columns.Where(column => options.Mode != AdminImportMode.CreateUsers || !CreateFields.Contains(column)).ToList();
        foreach (var column in attributes)
        {
            if (ColumnProblem(column, policy, schema) is { } problem)
            {
                return (null, (AdminImportExportErrorCodes.AttributeRefused, problem, $"{column} can't be imported"));
            }
        }

        if (attributes.Count > 0 && !gate.Policy.AllowAttributeEditing)
        {
            return (null, (AdminErrorCodes.EditingDisabled, "Editing attributes is turned off in the broker policy, so an import can't set them.", "attribute editing is turned off"));
        }

        if (options.Mode == AdminImportMode.Update)
        {
            if (options.Match == AdminImportMatch.UserPrincipalName && objects.Rules.NeverRead.Contains("userPrincipalName"))
            {
                return (null, (AdminImportExportErrorCodes.InvalidOptions, "userPrincipalName is hidden by the broker policy, so rows can't be matched by it.", "matching by a hidden attribute"));
            }

            return (new ImportSetup(options, kinds, schema), null);
        }

        if (!kinds.Contains(AdminObjectKind.User))
        {
            return (null, (AdminImportExportErrorCodes.KindNotAllowed, "Users can't be imported here (Settings, Import and export).", "User isn't in ImportExport:AllowedObjectTypes"));
        }

        if (options.PasswordsFromFile && !policy.AllowPasswordColumn)
        {
            return (null, (AdminImportExportErrorCodes.InvalidOptions, "Passwords from the file aren't allowed here, so every new user gets a generated one (Settings, Import and export).",
                "a password column without ImportExport:AllowPasswordColumn"));
        }

        if (!createDirectory.IsAvailable)
        {
            return (null, (AdminErrorCodes.ObjectsUnavailable, AdminObjects.UnavailableMessage, "objects can't be created here"));
        }

        ResolvedTemplate? template = null;
        if (options.Template is { } name)
        {
            if (templates.Policy is not { } templatePolicy)
            {
                return (null, (AdminCreateErrorCodes.TemplateUnusable, "Templates can't be used right now: their settings have a problem.", "the AdminTemplates settings can't be used"));
            }

            if (templatePolicy.For(AdminNewObjectKind.User).FirstOrDefault(item => string.Equals(item.Name.Trim(), name.Trim(), StringComparison.OrdinalIgnoreCase)) is not { } chosen)
            {
                return (null, (AdminCreateErrorCodes.TemplateUnusable, "That template doesn't exist (anymore). Choose another.", $"no user template called {name}"));
            }

            template = await templates.ResolveAsync(admin.Account, chosen, log: true, cancellationToken);
            if (template.Problem is { } problem)
            {
                return (null, (AdminCreateErrorCodes.TemplateUnusable, $"The template {chosen.Name} can't be used right now. {problem}", $"template {chosen.Name} can't be used"));
            }
        }

        AdminEntry? parent;
        if (options.Parent is { } parentId)
        {
            parent = await objects.ReadInDomainAsync(admin.Account, AdminTarget.FromGuid(parentId), objects.Rules.Without(AdminCreateContainers.Attributes), AdminObjects.MaxValues, cancellationToken);
            if (parent is null || AdminObjects.Id(parent) is null)
            {
                return (null, (AdminErrorCodes.NotFound, "That container doesn't exist, or you can't see it.", "the container wasn't found"));
            }
        }
        else if (template?.DefaultContainer is { } templateContainer)
        {
            parent = templateContainer;
        }
        else
        {
            return (null, (AdminImportExportErrorCodes.InvalidOptions, "Choose where the new users go, or a template with a default OU.", "no container for new users"));
        }

        if (AdminCreateContainers.Problem(AdminNewObjectKind.User, parent) is { } wrongPlace)
        {
            return (null, (AdminCreateErrorCodes.WrongContainer, wrongPlace, $"{parent.DistinguishedName} can't hold users"));
        }

        var suffixes = await createDirectory.UpnSuffixesAsync(cancellationToken);
        var wanted = template?.Template.UpnSuffix;
        var defaultSuffix = suffixes.FirstOrDefault(suffix => wanted is not null && string.Equals(suffix, wanted.Trim(), StringComparison.OrdinalIgnoreCase)) ?? (suffixes.Count > 0 ? suffixes[0] : null);
        if (defaultSuffix is null)
        {
            return (null, (AdminImportExportErrorCodes.InvalidOptions, "The forest's sign-in name suffixes couldn't be read.", "no UPN suffixes"));
        }

        return (new ImportSetup(options with { Parent = AdminObjects.Id(parent) }, kinds, schema)
        {
            Parent = parent,
            Template = template,
            UpnSuffixes = suffixes,
            DefaultSuffix = defaultSuffix,
            MustChangePassword = template?.Template.MustChangePassword ?? true,
            PasswordNeverExpires = template?.Template.PasswordNeverExpires ?? false,
            Disabled = template?.Template.Disabled ?? false,
        }, null);
    }

    /// <summary>Why a column can't be imported, or null when it can. Its name is checked against the schema as the admin reads it.</summary>
    public string? ColumnProblem(string column, ImportExportPolicy policy, DirectorySchema schema)
    {
        ArgumentNullException.ThrowIfNull(policy);
        ArgumentNullException.ThrowIfNull(schema);
        if (objects.Rules.NeverRead.Contains(column) || ExportAttributes.IsSecretByName(column))
        {
            return $"{column} is a secret, or hidden by the broker policy, so it's never imported.";
        }

        if (!policy.AttributeNames.Contains(column, StringComparer.OrdinalIgnoreCase) || !ImportExportPolicy.MayImport(column))
        {
            return $"{column} isn't one of the attributes imports may set (Settings, Import and export).";
        }

        if (gate.Policy.ReadOnly.Contains(column))
        {
            return $"{column} is read-only in the broker policy.";
        }

        if (schema.Attribute(column) is not { } attribute)
        {
            return $"{column} isn't an attribute in this directory's schema.";
        }

        var syntax = AdminAttributeRules.SyntaxOf(attribute);
        return !AdminAttributeRules.IsEditable(syntax) || syntax == AdminAttributeSyntax.DistinguishedName || attribute.IsSystemOnly || attribute.IsConstructed || attribute.IsBackLink
            ? $"{attribute.Name} holds a kind of value an import doesn't set. Change it in the All attributes tab."
            : null;
    }

    private const string ProtectedSignInProblem =
        "It changes a protected account or group (adminCount=1) or adds someone to the SHIP admin group, or changes a SHIP admin's account, so it needs a recent sign-in. Sign in again, then preview again.";

    /// <summary>What <paramref name="row"/> would do now. Nothing changes.</summary>
    public Task<ImportWork> EvaluateAsync(AdminSession admin, ImportSetup setup, AdminImportRow row, BrokerRequest request, SessionRequest session, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(admin);
        ArgumentNullException.ThrowIfNull(setup);
        ArgumentNullException.ThrowIfNull(row);
        return setup.Options.Mode == AdminImportMode.CreateUsers
            ? EvaluateCreateAsync(admin, setup, row, request, session, cancellationToken)
            : EvaluateUpdateAsync(admin, setup, row, cancellationToken);
    }

    private async Task<ImportWork> EvaluateCreateAsync(AdminSession admin, ImportSetup setup, AdminImportRow row, BrokerRequest request, SessionRequest session, CancellationToken cancellationToken)
    {
        var values = Values(setup, row);
        string? Value(string name) => values.GetValueOrDefault(name) is { Length: > 0 } text ? text : null;
        var given = Value("givenName");
        var surname = Value("sn");
        var initials = Value("initials");
        GeneratedAccountNames? generated = null;
        if (given is not null && surname is not null)
        {
            try
            {
                generated = new AccountNameGenerator(setup.DefaultSuffix!).Generate(given, initials, surname);
            }
            catch (ArgumentException)
            {
                // No letters or digits to make a sign-in name from; the row must give one.
            }
        }

        var display = Value("displayName") ?? generated?.DisplayName ?? (string.Join(' ', new[] { given, surname }.OfType<string>()) is { Length: > 0 } joined ? joined : null);
        var name = Value("cn") ?? display;
        var sam = Value("sAMAccountName") ?? generated?.SamAccountName;
        string? prefix;
        string? suffix = setup.DefaultSuffix;
        if (Value("userPrincipalName") is { } upn)
        {
            var at = upn.LastIndexOf('@');
            prefix = at > 0 ? upn[..at] : upn;
            if (at > 0)
            {
                suffix = setup.UpnSuffixes.FirstOrDefault(known => string.Equals(known, upn[(at + 1)..], StringComparison.OrdinalIgnoreCase));
                if (suffix is null)
                {
                    return ImportWork.Skip(row.Line, display, null, $"{upn[(at + 1)..]} isn't one of this forest's sign-in name suffixes.", AdminCreateErrorCodes.InvalidFields);
                }
            }
        }
        else
        {
            prefix = generated?.UserPrincipalName[..generated.UserPrincipalName.LastIndexOf('@')] ?? sam;
        }

        // A sign-in name alone gives the pre-Windows 2000 name too, as much of it as fits; the name checks below refuse one that can't be used.
        sam ??= prefix is { Length: > 0 } ? prefix[..Math.Min(prefix.Length, MaxSamAccountNameLength)] : null;

        // The New user wizard's rule: a first or last name. The wizard's own checks would say only "First name", so this says why.
        if (given is null && surname is null)
        {
            return ImportWork.Skip(row.Line, display ?? sam ?? prefix, null, "A new user needs a first or last name (givenName or sn), as in the New user wizard.",
                AdminCreateErrorCodes.InvalidFields);
        }

        if (name is null || display is null || sam is null || prefix is null)
        {
            return ImportWork.Skip(row.Line, display ?? sam, null,
                "A new user needs a first and last name, or a sign-in name (sAMAccountName or userPrincipalName) with its name.", AdminCreateErrorCodes.InvalidFields);
        }

        if (row.RemoveFromGroups is { Count: > 0 })
        {
            return ImportWork.Skip(row.Line, display, null, "A new user isn't in any group yet, so it can't leave one. Leave that column out.", BrokerErrorCodes.InvalidRequest);
        }

        var (join, groupProblem) = await GroupsAsync(admin, setup, row.AddToGroups, cancellationToken);
        if (groupProblem is { } problemText)
        {
            return ImportWork.Skip(row.Line, display, null, problemText.Message, problemText.Code);
        }

        // The template's groups are joined too, so they get the same checks as the row's own (critical, protected, may change members).
        var templateGroups = new List<ImportGroup>();
        if (setup.Template is { } chosen)
        {
            var (found, templateProblem) = await GroupsAsync(admin, setup, [.. chosen.Groups.Select(group => AdminObjects.Id(group)?.ToString("D") ?? string.Empty)], cancellationToken);
            if (templateProblem is { } bad)
            {
                return ImportWork.Skip(row.Line, display, null, $"The template's groups can't be used: {bad.Message}", bad.Code);
            }

            templateGroups = found;
        }

        if (join.Concat(templateGroups).Any(group => group.IsProtected || group.MakesAdmin) && !gate.HasStrictRecentSignIn(admin))
        {
            return ImportWork.Skip(row.Line, display, null, ProtectedSignInProblem, AdminErrorCodes.ReauthenticationRequired);
        }

        if (!gate.HasStrictRecentSignIn(admin) && await appAccounts.MakesAppAccountAsync(
                AdminNewObjectKind.User, name, setup.Parent!.DistinguishedName, join.Concat(templateGroups).Select(group => group.Id), cancellationToken))
        {
            return ImportWork.Skip(row.Line, display, null, "This would make an app account, which needs a recent sign-in. Sign in again to continue.", AdminErrorCodes.ReauthenticationRequired);
        }

        var user = new AdminNewUser(given, initials, surname, display, prefix, suffix!, sam, Value("mail"), string.Empty,
            setup.MustChangePassword, setup.PasswordNeverExpires, setup.Disabled);
        var create = new AdminCreateRequest(session, AdminNewObjectKind.User, setup.Options.Parent!.Value.ToString("D"), name, setup.Template?.Template.Name, Value("description"),
            User: user, MemberOf: [.. join.Select(group => group.Id.ToString("D"))]);
        if (AdminNewObjects.Problems(create) is { Count: > 0 } invalid)
        {
            return ImportWork.Skip(row.Line, display, null, $"Check these fields: {string.Join(", ", invalid)}.", AdminCreateErrorCodes.InvalidFields);
        }

        var parentDn = setup.Parent!.DistinguishedName;
        var taken = await createDirectory.FindNameClashesAsync(AdminCreateOperation.NameQuery(create, parentDn), cancellationToken);
        if (taken.Count > 0)
        {
            return ImportWork.Skip(row.Line, display, null, string.Join(" ", taken.Order().Select(field => AdminNameCheckOperation.Message(AdminNewObjectKind.User, field))),
                AdminCreateErrorCodes.NameTaken);
        }

        // Other columns are set once the user exists, after the template's values (which a column replaces).
        var edits = new List<AdminAttributeEdit>();
        var changes = new List<string> { $"New user {display} ({sam}, {prefix}@{suffix}) in {AdminDirectoryText.ContainerPath(AdminNewObjects.ChildDistinguishedName(AdminNewObjectKind.User, name, parentDn))}" };
        var userAttributes = setup.Schema.AllowedFor(UserClasses).Allowed;
        foreach (var (column, text) in values.Where(pair => !CreateFields.Contains(pair.Key) && pair.Value.Length > 0))
        {
            var attribute = setup.Schema.Attribute(column)!;
            if (!userAttributes.Contains(attribute.Name))
            {
                return ImportWork.Skip(row.Line, display, null, $"{attribute.Name} isn't an attribute users have.", AdminErrorCodes.NotEditable);
            }

            var encoded = AdminAttributeSheets.Encode(AdminAttributeRules.SyntaxOf(attribute), attribute, text);
            if (encoded.Message is { } message)
            {
                return ImportWork.Skip(row.Line, display, null, $"{attribute.Name}: {message}", AdminErrorCodes.InvalidValue);
            }

            var fromTemplate = setup.Template?.Values.Where(pair => string.Equals(pair.Key, attribute.Name, StringComparison.OrdinalIgnoreCase)).Select(pair => pair.Value).ToList() ?? [];
            if (fromTemplate is [var same] && string.Equals(same, encoded.Value, StringComparison.Ordinal))
            {
                continue;
            }

            edits.Add(new AdminAttributeEdit(attribute.Name, fromTemplate, [text]));
            changes.Add($"{attribute.Name}: \"{Short(text)}\"");
        }

        if (setup.Template is { } template)
        {
            changes.Add($"From the template {template.Template.Name}");
        }

        if (user.Mail is { } mail)
        {
            changes.Add($"Email: {mail}");
        }

        var groupNames = join.Select(group => group.Name).Concat(setup.Template?.Groups.Select(group => AdminObjects.ToSummary(group)?.Name).OfType<string>() ?? []).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        if (groupNames.Count > 0)
        {
            changes.Add($"Joins {string.Join(", ", groupNames)}");
        }

        if (setup.Options.PasswordsFromFile)
        {
            if (!BrokerRequests.IsValidPassword(row.Password))
            {
                return ImportWork.Skip(row.Line, display, null, "This row has no password, and passwords come from the file.", AdminCreateErrorCodes.InvalidFields);
            }

            if (await passwords.CheckAsync(admin.Account.SamAccountName, new PasswordOwner(sam, sam, display, given, surname), row.Password!, $"import by {admin.Account.SamAccountName}",
                    accept: null, cancellationToken) is { } weak)
            {
                var refused = weak.Respond(request);
                return ImportWork.Skip(row.Line, display, null, $"The password in the file can't be used: {refused.ErrorMessage}", refused.ErrorCode ?? AdminErrorCodes.InvalidValue);
            }

            changes.Add("Gets the password from the file");
        }
        else
        {
            changes.Add("Gets a generated password, shown once after it's created");
        }

        if (user.MustChangePassword)
        {
            changes.Add("Must change the password at the next sign-in");
        }

        if (user.Disabled)
        {
            changes.Add("Created disabled");
        }

        return new ImportWork(row.Line, AdminImportRowAction.Create, display, null, changes) { Create = create, Edits = edits, Join = join, Template = TemplateContents(setup.Template) };
    }

    private async Task<ImportWork> EvaluateUpdateAsync(AdminSession admin, ImportSetup setup, AdminImportRow row, CancellationToken cancellationToken)
    {
        var key = row.Key?.Trim();
        if (string.IsNullOrEmpty(key))
        {
            return ImportWork.Skip(row.Line, null, null, $"This row has no {MatchLabel(setup.Options.Match)} to find the object by.", BrokerErrorCodes.InvalidRequest);
        }

        var (state, missing) = await FindAsync(admin, setup, key, cancellationToken);
        if (state is null)
        {
            return ImportWork.Skip(row.Line, key, null, missing!, AdminErrorCodes.NotFound);
        }

        var summary = state.Details.Summary;
        var sid = state.Details.Sid;
        AuditScope.AddTarget(summary.Id, sid);
        ImportWork Skip(string problem, string code) => ImportWork.Skip(row.Line, summary.Name, summary.Id, problem, code);
        if (!setup.Kinds.Contains(summary.Kind))
        {
            return Skip("Imports don't change this kind of object here (Settings, Import and export).", AdminImportExportErrorCodes.KindNotAllowed);
        }

        if (AdminSelfChanges.IsSelf(admin, summary.Kind, summary.Id, sid))
        {
            return Skip("This is your own account. Change it on its page, where SHIP checks you can't lock yourself out.", AdminErrorCodes.SelfAction);
        }

        if (state.Details.IsCritical)
        {
            return Skip("SHIP never changes this object. It's critical to the domain.", AdminErrorCodes.ProtectedAccount);
        }

        if (summary.IsProtected && !gate.Policy.AllowProtectedAccounts)
        {
            return Skip("It's protected (adminCount=1), and changes to protected accounts are turned off on this broker.", AdminErrorCodes.ProtectedAccount);
        }

        var changes = new List<string>();
        var edits = new List<AdminAttributeEdit>();
        var values = Values(setup, row).Where(pair => pair.Value.Length > 0 || setup.Options.ClearEmptyValues).ToList();
        if (values.Count > 0)
        {
            // Only the mapped attributes are read; the sheet's head still brings what the protection and permission checks need.
            if (await sheets.ReadAsync(admin.Account, AdminTarget.FromGuid(summary.Id), cancellationToken, [.. values.Select(pair => pair.Key)]) is not { } sheet)
            {
                return Skip("It doesn't exist anymore, or you can't see it.", AdminErrorCodes.NotFound);
            }

            foreach (var (column, text) in values)
            {
                var attribute = setup.Schema.Attribute(column)!;
                var current = sheet.Values.Texts(attribute.Name);
                if (!sheet.Allowed.Contains(attribute.Name))
                {
                    return Skip($"{attribute.Name} isn't an attribute of this kind of object.", AdminErrorCodes.NotEditable);
                }

                // Replacing every value of one with several (or more than SHIP read) would drop values the preview never showed.
                if (current.Count > 1 || sheet.Values.IsTruncated(attribute.Name))
                {
                    return Skip($"{attribute.Name} has more than one value here, so an import doesn't replace them. Change it on its page.", AdminErrorCodes.NotEditable);
                }

                if (text.Length == 0)
                {
                    if (current is [var cleared])
                    {
                        edits.Add(new AdminAttributeEdit(attribute.Name, current, []));
                        changes.Add($"{attribute.Name}: \"{Short(cleared)}\" cleared");
                    }

                    continue;
                }

                var encoded = AdminAttributeSheets.Encode(AdminAttributeRules.SyntaxOf(attribute), attribute, text);
                if (encoded.Message is { } message)
                {
                    return Skip($"{attribute.Name}: {message}", AdminErrorCodes.InvalidValue);
                }

                if (current is [var only] && string.Equals(only, encoded.Value, StringComparison.Ordinal))
                {
                    continue;
                }

                edits.Add(new AdminAttributeEdit(attribute.Name, current, [text]));
                changes.Add(current is [var before] ? $"{attribute.Name}: \"{Short(before)}\" becomes \"{Short(text)}\"" : $"{attribute.Name}: set to \"{Short(text)}\"");
            }

            // The All attributes tab's own checks: writable here and by the admin, the syntax and range, one value where one fits.
            if (edits.Count > 0 && await sheets.PlanAsync(sheet, edits, _ => Task.FromResult<string?>(null), editor: admin) is { Refusal: { } refused })
            {
                return Skip(refused.Message, refused.Code);
            }
        }

        var join = new List<ImportGroup>();
        var leave = new List<ImportGroup>();
        if (row.AddToGroups is { Count: > 0 } || row.RemoveFromGroups is { Count: > 0 })
        {
            if (!AdminObjectText.IsPrincipal(summary.Kind))
            {
                return Skip("Only users, groups, computers and contacts can be group members.", AdminErrorCodes.WrongKind);
            }

            var (adds, addProblem) = await GroupsAsync(admin, setup, row.AddToGroups, cancellationToken);
            var (removes, removeProblem) = await GroupsAsync(admin, setup, row.RemoveFromGroups, cancellationToken);
            if ((addProblem ?? removeProblem) is { } problem)
            {
                return Skip(problem.Message, problem.Code);
            }

            if (adds.Select(group => group.Id).Intersect(removes.Select(group => group.Id)).Any() || adds.Concat(removes).Any(group => group.Id == summary.Id))
            {
                return Skip("A group can't be joined and left at once, and a group can't be a member of itself.", BrokerErrorCodes.InvalidRequest);
            }

            // When memberOf is hidden, cut short or empty (possibly unreadable), membership can't be told; the change itself
            // ignores members already there, and a removal of one that isn't there changes nothing.
            var links = state.Details.MemberOf;
            var known = !objects.Rules.NeverRead.Contains("memberOf") && !state.Details.MemberOfTruncated && links.Count > 0;
            bool IsMember(ImportGroup group) => links.Any(link => link.Id == group.Id);
            var primary = state.Details.PrimaryGroup?.Id;
            foreach (var group in adds)
            {
                if (group.Id == primary || IsMember(group))
                {
                    continue;
                }

                join.Add(group);
                changes.Add($"Joins {group.Name}");
            }

            foreach (var group in removes)
            {
                if (group.Id == primary)
                {
                    return Skip($"{group.Name} is its primary group, which can't be left here. Change its primary group first.", AdminErrorCodes.ValueRejected);
                }

                if (known && !IsMember(group))
                {
                    continue;
                }

                leave.Add(group);
                changes.Add(IsMember(group) ? $"Leaves {group.Name}" : $"Leaves {group.Name}, if it's a direct member");
            }

            // A group leaving a group can be the admin's route into the console; the Members tab refuses that, so the
            // preview does too, before anything of the row is written.
            if (summary.Kind == AdminObjectKind.Group && leave.Count > 0 &&
                await routes.KeepsAdminAsync(admin, [.. leave.Select(group => new AdminGroupRoutes.Edge(summary.Id, group.Id))], null, cancellationToken) != true)
            {
                return Skip("Leaving these groups could take you out of the group that runs the directory admin console (or SHIP can't tell that it wouldn't). Ask another admin.",
                    AdminErrorCodes.SelfAction);
            }
        }

        if (changes.Count > 0 && (summary.IsProtected || join.Concat(leave).Any(group => group.IsProtected) || join.Any(group => group.MakesAdmin)) && !gate.HasStrictRecentSignIn(admin) ||
            changes.Count > 0 && await gate.StaleForAdminAccountAsync(admin, summary.Kind, sid, cancellationToken))
        {
            return Skip(ProtectedSignInProblem, AdminErrorCodes.ReauthenticationRequired);
        }

        return changes.Count == 0
            ? new ImportWork(row.Line, AdminImportRowAction.NoChange, summary.Name, summary.Id, ["Already that way."])
            : new ImportWork(row.Line, AdminImportRowAction.Update, summary.Name, summary.Id, changes) { Edits = edits, Join = join, Leave = leave };
    }

    /// <summary>What a template writes as it resolved just now: its values and its groups, in a fixed order.</summary>
    private static string? TemplateContents(ResolvedTemplate? template) => template is null ? null :
        string.Join('\u0001', template.Values.OrderBy(pair => pair.Key, StringComparer.OrdinalIgnoreCase).ThenBy(pair => pair.Value, StringComparer.Ordinal).Select(pair => $"{pair.Key}={pair.Value}")
            .Concat(template.Groups.Select(group => AdminObjects.Id(group)?.ToString("D") ?? string.Empty).Order(StringComparer.Ordinal))
            .Append(template.DefaultContainer is { } container ? AdminObjects.Id(container)?.ToString("D") ?? string.Empty : string.Empty)
            .Append(template.Template.MustChangePassword.ToString()).Append(template.Template.PasswordNeverExpires.ToString()).Append(template.Template.Disabled.ToString()));

    /// <summary>The row's values by the schema's names, trimmed.</summary>
    private static Dictionary<string, string> Values(ImportSetup setup, AdminImportRow row)
    {
        var values = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var (column, text) in row.Values)
        {
            var name = setup.Schema.Attribute(column)?.Name ?? column;
            values[name] = text?.Trim() ?? string.Empty;
        }

        return values;
    }

    /// <summary>The object an update row names, found as the admin among the kinds the policy allows: exactly one, or why not.</summary>
    private async Task<(AdminObjectState? State, string? Problem)> FindAsync(AdminSession admin, ImportSetup setup, string key, CancellationToken cancellationToken)
    {
        if (key.Length > MaxKeyLength || key.Any(char.IsControl))
        {
            return (null, $"That isn't a {MatchLabel(setup.Options.Match)}.");
        }

        Guid id;
        if (setup.Options.Match == AdminImportMatch.ObjectGuid)
        {
            if (!Guid.TryParse(key, out id) || id == Guid.Empty)
            {
                return (null, "That isn't an objectGUID.");
            }
        }
        else
        {
            var attribute = setup.Options.Match == AdminImportMatch.UserPrincipalName ? "userPrincipalName" : "sAMAccountName";
            var kinds = string.Concat(setup.Kinds.Order().Select(kind => AdminObjectText.Filter(Filter(kind), null, containersOnly: false, advanced: true)));
            var filter = $"(&(|{kinds})({attribute}={LdapFilter.Escape(key)}))";
            var found = await directory.SearchAsync(admin.Account, new QuerySearch(filter, objects.Rules.Without(["objectGUID", attribute]), 2), cancellationToken);
            var matches = found.Entries.Where(entry => entry.Texts(attribute).Contains(key, StringComparer.OrdinalIgnoreCase)).ToList();
            if (found.More || matches.Count > 1)
            {
                return (null, $"More than one object has the {MatchLabel(setup.Options.Match)} {key}.");
            }

            if (matches is not [var match] || AdminObjects.Id(match) is not { } matchId)
            {
                return (null, $"Nothing has the {MatchLabel(setup.Options.Match)} {key}, or you can't see it.");
            }

            id = matchId;
        }

        return await objects.ReadAsync(admin.Account, AdminTarget.FromGuid(id), cancellationToken) is { } state
            ? (state, null)
            : (null, $"Nothing has the {MatchLabel(setup.Options.Match)} {key}, or you can't see it.");
    }

    /// <summary>The groups a row names, each read once per request, without repeats; or the first that can't be used.</summary>
    private async Task<(List<ImportGroup> Groups, (string Message, string Code)? Problem)> GroupsAsync(
        AdminSession admin, ImportSetup setup, IReadOnlyList<string>? names, CancellationToken cancellationToken)
    {
        var groups = new List<ImportGroup>();
        foreach (var name in names ?? [])
        {
            var key = name?.Trim() ?? string.Empty;
            if (key.Length == 0)
            {
                continue;
            }

            if (!setup.Groups.TryGetValue(key, out var found))
            {
                found = await GroupAsync(admin, key, cancellationToken);
                setup.Groups[key] = found;
            }

            if (found.Problem is { } problem)
            {
                return (groups, (problem, AdminErrorCodes.NotFound));
            }

            if (groups.All(group => group.Id != found.Group!.Id))
            {
                // Only matters without a fresh sign-in, so the walk up the group's memberships is skipped with one.
                if (!setup.MakesAdmin.TryGetValue(found.Group!.Id, out var makesAdmin))
                {
                    makesAdmin = !gate.HasStrictRecentSignIn(admin) && await routes.AddsAdminsAsync(admin, found.Group, cancellationToken);
                    setup.MakesAdmin[found.Group.Id] = makesAdmin;
                }

                groups.Add(new ImportGroup(found.Group.Id, found.Group.Details.Summary.Name, found.Group.Details.Summary.IsProtected, makesAdmin));
            }
        }

        return (groups, null);
    }

    /// <summary>
    /// A group named by sAMAccountName or objectGUID, as the admin: exactly one group, not critical, not protected while
    /// protected changes are off, and one whose members the admin may change. Never a name that resolves to several.
    /// </summary>
    private async Task<(AdminObjectState? Group, string? Problem)> GroupAsync(AdminSession admin, string name, CancellationToken cancellationToken)
    {
        if (name.Length > MaxGroupNameLength || name.Any(char.IsControl))
        {
            return (null, "That isn't a group name.");
        }

        if (!Guid.TryParse(name, out var id) || id == Guid.Empty)
        {
            var found = await directory.SearchAsync(admin.Account, new QuerySearch($"(&(objectCategory=group)(sAMAccountName={LdapFilter.Escape(name)}))", ["objectGUID", "sAMAccountName"], 2), cancellationToken);
            if (found.More || found.Entries.Count > 1)
            {
                return (null, $"More than one group is called {name}.");
            }

            if (found.Entries is not [var entry] || AdminObjects.Id(entry) is not { } groupId)
            {
                return (null, $"There's no group called {name}, or you can't see it.");
            }

            id = groupId;
        }

        if (await objects.ReadAsync(admin.Account, AdminTarget.FromGuid(id), cancellationToken) is not { } group)
        {
            return (null, $"There's no group called {name}, or you can't see it.");
        }

        var label = group.Details.Summary.Name;
        if (group.Details.Summary.Kind != AdminObjectKind.Group)
        {
            return (null, $"{label} isn't a group.");
        }

        if (group.Details.IsCritical)
        {
            return (null, $"SHIP never changes {label}. It's critical to the domain.");
        }

        if (group.Details.Summary.IsProtected && !gate.Policy.AllowProtectedAccounts)
        {
            return (null, $"Changes to protected groups such as {label} are turned off on this broker.");
        }

        var rights = await objects.Directory.ReadAsync(admin.Account, AdminTarget.FromGuid(group.Id), ["objectGUID", "allowedAttributesEffective"], AdminObjects.MaxValues, cancellationToken);
        return rights is not null && rights.Texts("allowedAttributesEffective").Contains("member", StringComparer.OrdinalIgnoreCase)
            ? (group, null)
            : (null, $"Active Directory doesn't let you change the members of {label}.");
    }

    private static AdminObjectFilter Filter(AdminObjectKind kind) => kind switch
    {
        AdminObjectKind.User => AdminObjectFilter.User,
        AdminObjectKind.Group => AdminObjectFilter.Group,
        AdminObjectKind.Computer => AdminObjectFilter.Computer,
        _ => AdminObjectFilter.Contact,
    };

    public static string MatchLabel(AdminImportMatch match) => match switch
    {
        AdminImportMatch.UserPrincipalName => "userPrincipalName",
        AdminImportMatch.ObjectGuid => "objectGUID",
        _ => "sAMAccountName",
    };

    private static string Short(string value) => value.Length <= ShownValueLength ? value : value[..ShownValueLength] + "…";
}
