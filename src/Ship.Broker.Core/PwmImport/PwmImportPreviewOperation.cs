using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.Extensions.Logging;
using Ship.Broker.Core.Admin;
using Ship.Broker.Core.Operations;
using Ship.Broker.Core.Settings;
using Ship.Channel;

namespace Ship.Broker.Core.PwmImport;

/// <summary>
/// <see cref="PwmImportOperations.Preview"/>: reads an uploaded PwmConfiguration.xml for an admin who signed in recently and
/// says what it would change in SHIP. It saves nothing: the portal saves what the admin picks with
/// <see cref="SettingsOperations.Update"/>, so every value gets the same checks and audit as a change made by hand.
/// </summary>
public sealed partial class PwmImportPreviewOperation(AdminGate gate, SettingsService settings, ILogger<PwmImportPreviewOperation> logger) : IBrokerOperation
{
    private static readonly Dictionary<string, string> BrandingLabels = new(StringComparer.Ordinal)
    {
        ["SiteName"] = "Site name",
        ["AccentColor"] = "Accent color",
        ["Logo"] = "Logo",
    };

    public string Name => PwmImportOperations.Preview;

    public async Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken)
    {
        if (!BrokerRequests.TryRead<PwmImportRequest>(request, out var input) || input.Configuration is not { Length: > 0 and <= PwmImportRequest.MaxBytes } file)
        {
            return BrokerRequests.InvalidRequest(request);
        }

        try
        {
            var (admin, refusal) = await gate.EnterAsync(request, input.Session, cancellationToken);
            if (admin is null)
            {
                return refusal!;
            }

            var name = admin.Account.SamAccountName;
            if (!gate.HasRecentSignIn(admin))
            {
                LogRefused(logger, name, $"signed in {admin.Ticket.IssuedAt:u}, longer ago than the policy allows for changes");
                return BrokerResponse.Fail(request.Id, AdminErrorCodes.ReauthenticationRequired, "Importing settings needs a recent sign-in. Sign in again to continue.");
            }

            PwmConfiguration configuration;
            try
            {
                configuration = PwmConfiguration.Read(file, cancellationToken);
            }
            catch (PwmConfigurationException ex)
            {
                LogRefused(logger, name, ex.Message);
                return BrokerResponse.Fail(request.Id, PwmImportErrorCodes.NotPwmConfiguration, ex.Message);
            }

            var plan = PwmImportMapper.Map(configuration);
            var preview = new PwmImportPreview(plan.PwmVersion, Changes(plan), plan.Notes, plan.Unused);
            var notImported = preview.Notes.Count(note => note.Kind != PwmImportNoteKind.AlreadyMatches);
            LogPreviewed(logger, name, preview.Changes.Count, notImported, plan.PwmVersion ?? "version unknown");
            return BrokerResponse.Ok(request.Id, preview);
        }
        finally
        {
            // The file holds PWM's encrypted secrets; don't leave it lying around in memory.
            CryptographicOperations.ZeroMemory(file);
        }
    }

    /// <summary>Each proposal with its label, the value it has now and whether saving it would be refused.</summary>
    private List<PwmImportChange> Changes(PwmImportPlan plan)
    {
        var changes = new List<PwmImportChange>();
        foreach (var group in plan.Proposals.GroupBy(proposal => proposal.Section, StringComparer.Ordinal))
        {
            if (group.Key == PwmImportChange.BrandingSection)
            {
                changes.AddRange(group.Select(proposal => Change(proposal, "General", BrandingLabels[proposal.Setting], PwmImportMapper.Describe(proposal.Value), null, false, false, [])));
                continue;
            }

            var values = new JsonObject();
            foreach (var proposal in group)
            {
                values[proposal.Setting] = proposal.Value?.DeepClone();
            }

            if (settings.Propose(group.Key, JsonSerializer.SerializeToElement(values)) is not { } proposed)
            {
                continue;
            }

            foreach (var proposal in group)
            {
                var item = proposed.Items.FirstOrDefault(candidate => string.Equals(candidate.Key, proposal.Setting, StringComparison.OrdinalIgnoreCase));
                var errors = proposed.Errors.Where(error => IsFor(error.Field, proposal.Setting)).Select(error => error.Message).ToList();
                // Errors about a setting that isn't proposed (or the section as a whole) apply to every proposal of the section.
                errors.AddRange(proposed.Errors
                    .Where(error => !group.Any(other => IsFor(error.Field, other.Setting)))
                    .Select(error => error.Field.Length == 0 ? error.Message : $"With the other settings here, the save would be refused: {error.Message}"));
                changes.Add(Change(proposal, proposed.Title, item?.Label ?? proposal.Setting, item?.NewText ?? PwmImportMapper.Describe(proposal.Value), item?.CurrentText,
                    item?.Unchanged ?? false, item?.IsUnset ?? true, errors) with { Version = proposed.Version });
            }
        }

        return changes;
    }

    private static PwmImportChange Change(
        PwmProposal proposal, string sectionTitle, string label, string valueText, string? currentText, bool unchanged, bool isUnset, List<string> errors)
    {
        var note = string.Join(" ", new[] { proposal.Note }.Concat(errors).Where(text => !string.IsNullOrEmpty(text)).Distinct(StringComparer.Ordinal));
        return new PwmImportChange(
            $"{proposal.Section}.{proposal.Setting}",
            proposal.Section,
            sectionTitle,
            proposal.Setting,
            label,
            JsonSerializer.SerializeToElement(proposal.Value),
            valueText,
            currentText,
            proposal.From,
            note.Length == 0 ? null : note,
            proposal.Recommended && errors.Count == 0 && !unchanged && (!proposal.OnlyWhenUnset || isUnset),
            unchanged);
    }

    private static bool IsFor(string field, string setting) =>
        string.Equals(field, setting, StringComparison.OrdinalIgnoreCase) ||
        field.StartsWith(setting + "[", StringComparison.OrdinalIgnoreCase) ||
        field.StartsWith(setting + ".", StringComparison.OrdinalIgnoreCase);

    [LoggerMessage(EventId = 8101, Level = LogLevel.Information, Message = "PWM configuration read for {Admin}: {Changes} settings it can set, {NotImported} PWM settings it can't import ({Version}). Nothing was saved yet.")]
    private static partial void LogPreviewed(ILogger logger, string admin, int changes, int notImported, string version);

    [LoggerMessage(EventId = 8102, Level = LogLevel.Warning, Message = "PWM import refused for {Admin}: {Reason}.")]
    private static partial void LogRefused(ILogger logger, string admin, string reason);
}
