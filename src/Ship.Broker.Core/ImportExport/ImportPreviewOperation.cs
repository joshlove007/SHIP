using Microsoft.Extensions.Logging;
using Ship.Broker.Core.Admin;
using Ship.Broker.Core.AdminCreate;
using Ship.Broker.Core.Operations;
using Ship.Channel;

namespace Ship.Broker.Core.ImportExport;

/// <summary>
/// <see cref="AdminImportExportOperations.Preview"/>: the dry run every import starts with. Each row is read and checked as
/// the admin (<see cref="ImportRows"/>); nothing changes. Rows that would act on the same object, or create the same names,
/// as an earlier row are skipped. When anything would change, the plan is kept for this admin to apply.
/// </summary>
internal sealed partial class ImportPreviewOperation(
    ImportExportAccess access, ImportRows rows, ImportPlans plans, ImportPreviewLimit limit, ILogger<ImportPreviewOperation> logger) : IBrokerOperation
{
    public string Name => AdminImportExportOperations.Preview;

    public async Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken)
    {
        if (!BrokerRequests.TryRead<AdminImportPreviewRequest>(request, out var input) || Options(input) is not { } options)
        {
            return BrokerRequests.InvalidRequest(request);
        }

        var (admin, policy, refusal) = await access.EnterAsync(request, input.Session, ImportExportAccess.Need.Import, cancellationToken);
        if (refusal is not null)
        {
            return refusal;
        }

        if (input.Rows.Count > policy!.MaxRows)
        {
            return access.Refuse(request, admin!, AdminImportExportErrorCodes.TooManyRows, $"An import may have at most {policy.MaxRows} rows. Split the file.",
                $"{input.Rows.Count} rows, more than ImportExport:MaxRows ({policy.MaxRows})");
        }

        var (setup, refused) = await rows.PrepareAsync(admin!, policy, options, cancellationToken);
        if (refused is { } why)
        {
            return access.Refuse(request, admin!, why.Code, why.Message, why.Reason);
        }

        var works = new List<ImportWork>();
        foreach (var row in input.Rows)
        {
            using (AuditScope.Item())
            {
                works.Add(await rows.EvaluateAsync(admin!, setup!, row, request, input.Session, cancellationToken));
            }
        }

        // As a single change would: the whole preview asks for the sign-in, so the page can offer it.
        if (works.Any(work => work.Code == AdminErrorCodes.ReauthenticationRequired))
        {
            return access.Refuse(request, admin!, AdminErrorCodes.ReauthenticationRequired,
                "Some rows change protected accounts or groups, so this needs a recent sign-in. Sign in again to continue.",
                "the file changes protected accounts or groups and the sign-in isn't recent");
        }

        works = Distinct(works);
        var answer = new AdminImportPlan(null, options.Mode, [.. works.Select(work => work.ToRow())], null);
        // Measured with a plan's id and expiry in it, before a plan is kept, so a preview too large to send keeps nothing.
        if (!limit.Fits(answer with { PlanId = Guid.Empty, ExpiresAt = DateTimeOffset.MaxValue }))
        {
            return access.Refuse(request, admin!, AdminImportExportErrorCodes.TooManyRows,
                "The preview of this file is too large to send at once. Split the file into smaller ones.", "the preview is larger than a channel message");
        }

        var byLine = input.Rows.ToDictionary(row => row.Line);
        var changes = works.Where(work => work.Action is AdminImportRowAction.Create or AdminImportRowAction.Update).Select(work => (work, byLine[work.Line])).ToList();
        var noChange = works.Count(work => work.Action == AdminImportRowAction.NoChange);
        var skipped = works.Count(work => work.Action == AdminImportRowAction.Skip);
        ImportPlan? plan = null;
        if (changes.Count > 0 && (plan = plans.Start(admin!, options, changes, noChange, skipped)) is null)
        {
            return access.Refuse(request, admin!, AdminImportExportErrorCodes.TooManyPlans,
                "Too many imports are waiting to be applied on the domain controller. Try again in a few minutes.", "the broker holds the most import plans it keeps");
        }

        var action = plan?.Description ?? (options.Mode == AdminImportMode.CreateUsers ? "create users" : "update objects");
        LogPreviewed(logger, admin!.Account.SamAccountName, action, plan?.Id, changes.Count, noChange, skipped);
        return BrokerResponse.Ok(request.Id, answer with { PlanId = plan?.Id, ExpiresAt = plan?.Expires });
    }

    /// <summary>
    /// Rows after the first that change the same object, or create a user with a name an earlier row takes, are skipped:
    /// applying both would undo or collide with the first.
    /// </summary>
    internal static List<ImportWork> Distinct(IReadOnlyList<ImportWork> works)
    {
        var targets = new Dictionary<Guid, int>();
        var names = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
        var result = new List<ImportWork>();
        foreach (var work in works)
        {
            if (work.Action == AdminImportRowAction.Update && work.TargetId is { } id)
            {
                if (targets.TryGetValue(id, out var earlier))
                {
                    result.Add(ImportWork.Skip(work.Line, work.Target, id, $"Line {earlier} already changes this object. Put its changes in one row.", AdminErrorCodes.ChangedMeanwhile));
                    continue;
                }

                targets[id] = work.Line;
            }

            if (work.Action == AdminImportRowAction.Create && work.Create is { User: { } user } create)
            {
                string[] keys =
                [
                    "sam:" + user.SamAccountName, "upn:" + user.UpnPrefix + "@" + user.UpnSuffix, "name:" + create.Parent + "/" + create.Name,
                    .. AdminNewObjects.Optional(user.Mail) is { } mail ? ["mail:" + mail] : Array.Empty<string>(),
                ];
                if (keys.FirstOrDefault(names.ContainsKey) is { } clash)
                {
                    result.Add(ImportWork.Skip(work.Line, work.Target, null, $"Line {names[clash]} already creates a user with this {Field(clash)}.", AdminCreateErrorCodes.NameTaken));
                    continue;
                }

                foreach (var key in keys)
                {
                    names[key] = work.Line;
                }
            }

            result.Add(work);
        }

        return result;
    }

    private static string Field(string key) => key[..key.IndexOf(':', StringComparison.Ordinal)] switch
    {
        "sam" => "pre-Windows 2000 name",
        "upn" => "sign-in name",
        "mail" => "email address",
        _ => "name in that container",
    };

    /// <summary>The request's options, when the rows fit them; null for anything malformed.</summary>
    private static ImportOptions? Options(AdminImportPreviewRequest input)
    {
        if (!Enum.IsDefined(input.Mode) || !Enum.IsDefined(input.Match) || input.Rows is not { Count: > 0 and <= AdminImportPreviewRequest.MaxRowsAccepted })
        {
            return null;
        }

        var create = input.Mode == AdminImportMode.CreateUsers;
        Guid? parent = null;
        if (input.Parent is not null)
        {
            if (!create || AdminTarget.Parse(input.Parent) is not { ObjectGuid: { } parentId })
            {
                return null;
            }

            parent = parentId;
        }

        if (!create && (input.Template is not null || input.PasswordsFromFile) || (create && input.ClearEmptyValues) || input.Template is { Length: 0 or > 64 })
        {
            return null;
        }

        var columns = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        var lines = new HashSet<int>();
        long total = 0;
        foreach (var row in input.Rows)
        {
            if (row is null || row.Line <= 0 || !lines.Add(row.Line) || row.Values is null || (row.Key is not null) == create ||
                (row.Password is not null && (!input.PasswordsFromFile || !BrokerRequests.IsValidPassword(row.Password))) ||
                row.AddToGroups is { Count: > AdminImportPreviewRequest.MaxGroupsPerRow } || row.RemoveFromGroups is { Count: > AdminImportPreviewRequest.MaxGroupsPerRow })
            {
                return null;
            }

            foreach (var (column, value) in row.Values)
            {
                if (!ExportAttributes.IsName(column) || value is null || value.Length > AdminImportPreviewRequest.MaxValueLength || value.Contains('\0', StringComparison.Ordinal))
                {
                    return null;
                }

                columns.TryAdd(column, column);
                total += column.Length + value.Length;
            }

            foreach (var group in (row.AddToGroups ?? []).Concat(row.RemoveFromGroups ?? []))
            {
                if (group is null || group.Length > AdminImportPreviewRequest.MaxValueLength)
                {
                    return null;
                }

                total += group.Length;
            }

            total += (long)(row.Key?.Length ?? 0) + (row.Password?.Length ?? 0);
        }

        return columns.Count > AdminImportPreviewRequest.MaxColumns || total > AdminImportPreviewRequest.MaxTotalLength
            ? null
            : new ImportOptions(input.Mode, input.Match, parent, input.Template?.Trim(), input.PasswordsFromFile, input.ClearEmptyValues, [.. columns.Keys]);
    }

    [LoggerMessage(EventId = 7682, Level = LogLevel.Information,
        Message = "Admin {Admin} previewed an import ({Action}, plan {Plan}): {Change} rows to apply, {NoChange} already that way, {Skipped} skipped.")]
    private static partial void LogPreviewed(ILogger logger, string admin, string action, Guid? plan, int change, int noChange, int skipped);
}
