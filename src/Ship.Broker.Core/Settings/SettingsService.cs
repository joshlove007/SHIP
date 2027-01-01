using System.Reflection;
using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Primitives;
using Ship.Broker.Core.Sessions;
using Ship.Broker.Core.Admin;
using Ship.Broker.Core.Authenticator;
using Ship.Broker.Core.Dock;
using Ship.Broker.Core.Entra;
using Ship.Broker.Core.Family;
using Ship.Broker.Core.Helpdesk;
using Ship.Broker.Core.Mail;
using Ship.Broker.Core.Notifications;
using Ship.Broker.Core.Observability;
using Ship.Broker.Core.Oidc;
using Ship.Broker.Core.Operations;
using Ship.Broker.Core.Profile;
using Ship.Broker.Core.PushChannels;
using Ship.Broker.Core.Questions;
using Ship.Broker.Core.Recovery;
using Ship.Broker.Core.Registration;
using Ship.Channel;

namespace Ship.Broker.Core.Settings;

/// <summary>
/// Keeps the broker policy: describes it to the Settings area, saves admins' changes to policy.json, and picks up changes
/// made to the file by hand. Every change is checked before it applies; a file that can't be used leaves the last good
/// settings in place. Once applied, features see the new values on their next <c>IOptionsMonitor</c> read, with no restart.
/// </summary>
public sealed partial class SettingsService : IDisposable
{
    private const int MaxLoggedValueLength = 200;

    private readonly BrokerPolicyDocument _document;
    private readonly List<Section> _sections;
    private readonly IReadOnlyList<ISettingSecret> _secrets;
    private readonly IReadOnlyList<ISettingsAction> _actions;
    private readonly IReadOnlyList<ISettingsCheck> _checks;
    private readonly IReadOnlyList<ISettingsNotice> _notices;
    private readonly IReadOnlyList<ISettingsSaved> _saved;
    private readonly ILogger<SettingsService> _logger;
    private readonly SemaphoreSlim _gate = new(1, 1);
    private readonly IReadOnlyList<ISettingsUpgrade> _upgrades;
    private readonly IDisposable _watch;
    private string? _reportedProblem;

    public SettingsService(
        BrokerPolicyDocument document,
        IEnumerable<BrokerPolicySection> sections,
        IEnumerable<ISettingSecret> secrets,
        IEnumerable<ISettingsAction> actions,
        IEnumerable<ISettingsCheck> checks,
        IEnumerable<ISettingsNotice> notices,
        IEnumerable<ISettingsSaved> saved,
        IEnumerable<ISettingsUpgrade> upgrades,
        ILogger<SettingsService> logger)
    {
        ArgumentNullException.ThrowIfNull(document);
        _document = document;
        _sections =
        [
            .. sections
                .DistinctBy(section => section.SectionName, StringComparer.OrdinalIgnoreCase)
                .Select(section => new Section(
                    section.PolicyType,
                    section.SectionName,
                    section.PolicyType.GetCustomAttribute<SettingsSectionAttribute>(),
                    [.. SettingsSchema.Describe(section.PolicyType).OrderBy(setting => setting.Order)])),
        ];
        _secrets = [.. secrets];
        _actions = [.. actions];
        _checks = [.. checks];
        _notices = [.. notices];
        _saved = [.. saved];
        _logger = logger;

        // A file that couldn't be read at all is the host's to report (it decides whether that's worth stopping for).
        var problems = Problems(document.Snapshot());
        if (problems.Count > 0)
        {
            LogStartupProblems(_logger, BrokerPolicy.FileName, string.Join(" ", problems));
        }

        _reportedProblem = document.Problem;
        _upgrades = [.. upgrades];
        Upgrade(_upgrades);
        _watch = ChangeToken.OnChange(document.File.Watch, OnFileChanged);
    }

    // The broker's own changes to what's written; never over a file that couldn't be read or has a hand edit the broker
    // refused, or that changed since it was read.
    private void Upgrade(IEnumerable<ISettingsUpgrade> upgrades)
    {
        foreach (var upgrade in upgrades)
        {
            if (_document.IsUnreadable || _document.Problem is not null || Find(upgrade.Section) is not { } section)
            {
                continue;
            }

            var document = _document.Snapshot();
            if (PolicyJson.FindSection(document, section.Name, out var keys) is not JsonObject stored)
            {
                continue;
            }

            var updated = (JsonObject)stored.DeepClone();
            if (upgrade.Upgrade(updated) is not { } record)
            {
                continue;
            }

            foreach (var written in keys)
            {
                document.Remove(written);
            }

            document[SectionKey(keys, section.Name)] = updated;
            if (Problems(document, section).Count > 0)
            {
                continue;
            }

            var text = PolicyJson.Serialize(document);
            try
            {
                if (_document.File.Read() != _document.Text)
                {
                    // Edited meanwhile: that edit is read (and upgraded) on its own.
                    continue;
                }

                _document.File.Write(text);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                // Not written, so not applied either: the next start tries again.
                LogUpgradeFailed(_logger, ex, BrokerPolicy.FileName, section.Name);
                continue;
            }

            _document.Apply(document, text);
            record();
        }
    }

    /// <summary>
    /// Writes a section the broker itself keeps (one with no Settings page), replacing what it says. Never over a file that
    /// couldn't be read or has a hand edit the broker refused, or that changed since it was read.
    /// </summary>
    /// <returns>False when it couldn't be written.</returns>
    public async Task<bool> RecordAsync(string sectionName, JsonObject values, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(values);
        await _gate.WaitAsync(cancellationToken);
        try
        {
            ReloadLocked();
            // Not Find: that only knows the sections with a Settings page.
            if (_document.IsUnreadable || _document.Problem is not null ||
                _sections.FirstOrDefault(known => string.Equals(known.Name, sectionName, StringComparison.OrdinalIgnoreCase)) is not { } section)
            {
                return false;
            }

            var document = _document.Snapshot();
            PolicyJson.FindSection(document, section.Name, out var keys);
            foreach (var written in keys)
            {
                document.Remove(written);
            }

            document[SectionKey(keys, section.Name)] = values.DeepClone();
            if (Problems(document, section).Count > 0)
            {
                return false;
            }

            var text = PolicyJson.Serialize(document);
            try
            {
                if (_document.File.Read() != _document.Text)
                {
                    return false;
                }

                _document.File.Write(text);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                LogUpgradeFailed(_logger, ex, BrokerPolicy.FileName, section.Name);
                return false;
            }

            _document.Apply(document, text);
            _reportedProblem = null;
            LogRecorded(_logger, BrokerPolicy.FileName, section.Name);
            return true;
        }
        finally
        {
            _gate.Release();
        }
    }

    /// <summary>Reads the policy file again and applies it if it changed and can be used.</summary>
    public void Reload()
    {
        _gate.Wait();
        try
        {
            ReloadLocked();
        }
        finally
        {
            _gate.Release();
        }
    }

    /// <summary>Every section in menu order, with the details of <paramref name="sectionKey"/> (or of all of them).</summary>
    /// <returns>Null when <paramref name="sectionKey"/> names no section.</returns>
    public SettingsOverview? Describe(string? sectionKey, DateTimeOffset? recentSignInUntil)
    {
        _gate.Wait();
        try
        {
            ReloadLocked();
            var visible = Visible().ToList();
            var chosen = visible.Where(section => sectionKey is null || string.Equals(section.Name, sectionKey, StringComparison.OrdinalIgnoreCase)).ToList();
            if (sectionKey is not null && chosen.Count == 0)
            {
                return null;
            }

            var document = _document.Snapshot();
            return new SettingsOverview(
                [.. visible.Select(section => new SettingsSectionSummary(section.Name, section.Attribute!.Title, section.Attribute.Description, section.Attribute.Order))],
                [.. chosen.Select(section => DescribeSection(section, document))],
                _document.Problem,
                recentSignInUntil);
        }
        finally
        {
            _gate.Release();
        }
    }

    /// <summary>
    /// What saving <paramref name="values"/> (a JSON object of setting keys, as for a save) in a section would do, without
    /// saving: each setting's value now and after, in words, and what the save would refuse. Checks that need the directory or
    /// the admin (<see cref="ISettingsCheck"/>) only run when saving, which checks everything again anyway.
    /// </summary>
    /// <returns>Null when <paramref name="sectionKey"/> names no section.</returns>
    public SettingsProposal? Propose(string sectionKey, JsonElement values)
    {
        if (Find(sectionKey) is not { } section)
        {
            return null;
        }

        _gate.Wait();
        try
        {
            ReloadLocked();
            var current = BindOrDefault(section, out var problem);
            var proposed = BindOrDefault(section, out _);
            var defaults = Activator.CreateInstance(section.PolicyType)!;
            var errors = new List<SettingFieldError>();
            if (problem is not null || _document.Problem is not null)
            {
                errors.Add(new SettingFieldError(string.Empty, $"These settings can't be saved until {BrokerPolicy.FileName} on the domain controller is fixed: {problem ?? _document.Problem}"));
            }

            SettingValues.Apply(section.Settings, proposed, values, string.Empty, errors);
            if (errors.Count == 0)
            {
                errors.AddRange(SettingValidation.Validate(section.Settings, proposed));
            }

            var items = new List<SettingProposalItem>();
            var proposedKeys = values.ValueKind == JsonValueKind.Object ? values.EnumerateObject().Select(property => property.Name).ToList() : [];
            foreach (var key in proposedKeys)
            {
                if (section.Settings.FirstOrDefault(setting => setting.IsStored && string.Equals(setting.Key, key, StringComparison.OrdinalIgnoreCase)) is not { } setting)
                {
                    continue;
                }

                var now = SettingValues.ToJson(setting, setting.Property.GetValue(current));
                var after = SettingValues.ToJson(setting, setting.Property.GetValue(proposed));
                var unset = now is null || now is JsonArray { Count: 0 } || (now is JsonValue text && text.TryGetValue<string>(out var words) && words.Length == 0) ||
                            JsonNode.DeepEquals(now, SettingValues.ToJson(setting, setting.Property.GetValue(defaults)));
                items.Add(new SettingProposalItem(setting.Key, setting.Label, SettingValues.Describe(setting, now), SettingValues.Describe(setting, after), JsonNode.DeepEquals(now, after), unset));
            }

            var document = _document.Snapshot();
            return new SettingsProposal(section.Name, section.Attribute!.Title, PolicyJson.Version(PolicyJson.FindSection(document, section.Name, out _)), items, errors);
        }
        finally
        {
            _gate.Release();
        }
    }

    private const string WeakerNeedsStepUp = "Asking less often to confirm it's you needs you to confirm it's you for this change. Confirm it's you to continue.";

    // A change to which portals may show SHIP, or one that asks less often to confirm, uses up a new step-up of its own. Asked
    // last, under the write lock, once validation and the conflict checks have passed and right before the write, so a save
    // refused for anything else keeps it.
    private BrokerResponse? StepUpRefusal(BrokerRequest request, AdminSession admin, string section, bool weaker, Func<bool> newStepUp)
    {
        var trust = Dock.DockPolicy.IsHostTrust(section);
        if ((!trust && !weaker) || newStepUp())
        {
            return null;
        }

        if (trust)
        {
            RecordRefusal(admin, section, "no new step-up for a change to the portals SHIP trusts");
            return BrokerResponse.Fail(request.Id, AdminErrorCodes.ReauthenticationRequired, Dock.DockPolicy.NewStepUpMessage);
        }

        RecordRefusal(admin, section, "asking less often to confirm it's you needs a new confirm of its own");
        return BrokerResponse.Fail(request.Id, AdminErrorCodes.ReauthenticationRequired, WeakerNeedsStepUp);
    }

    /// <summary>
    /// Checks and saves one section's new values. The admin's recent sign-in has already been checked (as the policy asks for it);
    /// <paramref name="freshSignIn"/> says whether it is recent whatever the policy asks, which the Directory admin section
    /// needs for anything but turning "Confirm it's you" on. <paramref name="newStepUp"/> uses up the request's new step-up
    /// (<see cref="AdminGate.NewStepUp"/>), which a change to which portals may show SHIP and asking less often to confirm
    /// need each time: here, under the write lock and after the version check, so a retry after a conflict still has it.
    /// </summary>
    public async Task<BrokerResponse> UpdateAsync(BrokerRequest request, AdminSession admin, SettingsUpdateRequest input, bool freshSignIn, Func<bool> newStepUp, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(admin);
        ArgumentNullException.ThrowIfNull(input);
        ArgumentNullException.ThrowIfNull(newStepUp);
        var name = admin.Account.SamAccountName;
        if (Find(input.Section) is not { } section)
        {
            return BrokerResponse.Fail(request.Id, SettingsErrorCodes.UnknownSection, "This broker doesn't have that settings section. Reload the page.");
        }

        await _gate.WaitAsync(cancellationToken);
        try
        {
            ReloadLocked();
            if ((FilePending(request, admin, section) ?? Unreadable(request, admin, section)) is { } refused)
            {
                return refused;
            }

            var document = _document.Snapshot();
            var stored = PolicyJson.FindSection(document, section.Name, out var keys);
            if (!string.Equals(PolicyJson.Version(stored), input.Version, StringComparison.Ordinal))
            {
                RecordRefusal(admin, section.Name, "the settings changed after the admin read them");
                return BrokerResponse.Fail(request.Id, SettingsErrorCodes.Conflict,
                    "Someone else changed these settings after you opened them (here or in policy.json). Reload to see their changes, then make yours again.");
            }

            var before = BindOrDefault(section, out _);
            var policy = BindOrDefault(section, out _);
            var errors = new List<SettingFieldError>();
            SettingValues.Apply(section.Settings, policy, input.Values, string.Empty, errors);
            var secrets = ReadSecrets(section, input.Secrets, errors);
            // An import never asks less often than what's here now; a person can, with a sign-in just now.
            var keptStronger = false;
            if (input.Imported)
            {
                // Logged once the import is saved, so one that's refused below doesn't say it kept anything.
                keptStronger = KeepStronger(before, policy);
            }

            // Used up last, once nothing else can refuse the save (below, right before it's written).
            var weaker = !input.Imported && AsksLessOften(before, policy);

            if (!freshSignIn && NeedsFreshSignIn(section, before, policy, secrets.Count))
            {
                RecordRefusal(admin, section.Name, "these settings need a recent sign-in, and Confirm it's you hasn't been satisfied");
                return BrokerResponse.Fail(request.Id, AdminErrorCodes.ReauthenticationRequired, "Changing these settings needs a recent sign-in. Sign in again to continue.");
            }

            var keep = ReadKeepWritten(section, input.KeepWritten, errors);
            if (errors.Count == 0)
            {
                errors.AddRange(SettingValidation.Validate(section.Settings, policy));
            }

            if (errors.Count == 0)
            {
                foreach (var check in _checks)
                {
                    errors.AddRange(await check.CheckAsync(
                        new SettingsChange(section.Name, policy, admin)
                        {
                            Previous = before,
                            ChangedSecrets = [.. secrets.Select(entry => entry.Secret.Setting)],
                            ClearedSecrets = [.. secrets.Where(entry => entry.Value is null).Select(entry => entry.Secret.Setting)],
                        },
                        cancellationToken));
                }
            }

            if (errors.Count > 0)
            {
                RecordRefusal(admin, section.Name, "not valid: " + string.Join(", ", errors.Select(error => error.Field.Length == 0 ? section.Name : error.Field).Distinct()));
                return BrokerResponse.Ok(request.Id, new SettingsUpdateResult(null, errors));
            }

            var updated = WriteSection(section, policy, stored as JsonObject, keep);
            // A section written as flattened names is folded into one object by any save, even one that changes no value.
            var flattened = keys.Any(written => !string.Equals(written, section.Name, StringComparison.OrdinalIgnoreCase));
            var changed = (flattened || !JsonNode.DeepEquals(stored, updated)) && !(stored is null && updated.Count == 0 && input.KeepWritten is null);
            string? text = null;
            if (changed)
            {
                foreach (var written in keys)
                {
                    document.Remove(written);
                }

                // A section that was written stays written (as {} when everything is back at its default), and so does one
                // the admin chose to keep, so it still counts as set up.
                if (updated.Count > 0 || keys.Count > 0 || input.KeepWritten is not null)
                {
                    document[SectionKey(keys, section.Name)] = updated;
                }

                // The same check a hand edit gets, so the file is never written with something the broker couldn't read back.
                if (Problems(document, section) is { Count: > 0 } problems)
                {
                    throw new InvalidOperationException($"The new {section.Name} settings wouldn't read back: {string.Join(" ", problems)}");
                }

                text = PolicyJson.Serialize(document);
            }

            if (ChangedMeanwhile(request, admin, section) is { } changedMeanwhile)
            {
                return changedMeanwhile;
            }

            if (StepUpRefusal(request, admin, section.Name, weaker, newStepUp) is { } noStepUp)
            {
                return noStepUp;
            }

            // Secrets first, saved for the new values: if the policy write below then fails, a secret tied to other settings
            // (the SMTP password to its server) just doesn't match the policy in force and is held back. The other order
            // could leave new settings paired with an old secret.
            foreach (var (secret, value) in secrets)
            {
                if (value is null)
                {
                    secret.Clear();
                }
                else
                {
                    secret.Save(value, policy);
                }
            }

            if (text is not null)
            {
                _document.File.Write(text);
                _document.Apply(document, text);
                _reportedProblem = null;
            }

            var changes = string.Join("; ", Changes(section, before, policy, secrets));
            if (changes.Length > 0)
            {
                LogChanged(_logger, name, section.Name, changes);
                Report(new SettingsChange(section.Name, policy, admin) { Previous = before });
            }

            if (keptStronger)
            {
                LogKeptStronger(_logger, admin.Account.SamAccountName);
            }

            return BrokerResponse.Ok(request.Id, new SettingsUpdateResult(DescribeSection(section, _document.Snapshot()), []) { KeptStronger = keptStronger });
        }
        finally
        {
            _gate.Release();
        }
    }

    /// <summary>
    /// Removes a section from policy.json, so every setting in it is back at its default (secrets stay as they are). The
    /// admin's recent sign-in has already been checked. The defaults go through the same checks a save does, so for example
    /// the admin group can't be reset away.
    /// </summary>
    public async Task<BrokerResponse> ResetAsync(BrokerRequest request, AdminSession admin, SettingsResetRequest input, bool freshSignIn, Func<bool> newStepUp, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(newStepUp);
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(admin);
        ArgumentNullException.ThrowIfNull(input);
        if (Find(input.Section) is not { } section)
        {
            return BrokerResponse.Fail(request.Id, SettingsErrorCodes.UnknownSection, "This broker doesn't have that settings section. Reload the page.");
        }

        if (!freshSignIn && AlwaysAsksFreshSignIn(section.Name))
        {
            RecordRefusal(admin, section.Name, "these settings need a recent sign-in, and Confirm it's you hasn't been satisfied");
            return BrokerResponse.Fail(request.Id, AdminErrorCodes.ReauthenticationRequired, "Changing these settings needs a recent sign-in. Sign in again to continue.");
        }

        await _gate.WaitAsync(cancellationToken);
        try
        {
            ReloadLocked();
            if (FilePending(request, admin, section) is { } pending)
            {
                return pending;
            }

            if (_document.IsUnreadable || Unusable(_document.Configuration) is not null)
            {
                // The file as a whole is the problem; writing it from here would drop every other section.
                RecordRefusal(admin, section.Name, $"{BrokerPolicy.FileName} can't be read as a whole");
                return BrokerResponse.Fail(request.Id, SettingsErrorCodes.Unreadable,
                    $"{BrokerPolicy.FileName} can't be read as a whole, so it has to be fixed by hand: {_document.Problem ?? Unusable(_document.Configuration)}");
            }

            var document = _document.Snapshot();
            var stored = PolicyJson.FindSection(document, section.Name, out _);

            // Every name the section has goes, even flattened ones that can't be read as one section (a reset repairs those).
            var keys = PolicyJson.SectionKeys(document, section.Name);
            if (!string.Equals(PolicyJson.Version(stored), input.Version, StringComparison.Ordinal))
            {
                RecordRefusal(admin, section.Name, "the settings changed after the admin read them");
                return BrokerResponse.Fail(request.Id, SettingsErrorCodes.Conflict,
                    "Someone else changed these settings after you opened them (here or in policy.json). Reload to see their changes, then try again.");
            }

            var before = BindOrDefault(section, out _);
            var defaults = Activator.CreateInstance(section.PolicyType)!;
            var weaker = AsksLessOften(before, defaults);

            var errors = SettingValidation.Validate(section.Settings, defaults);
            if (errors.Count == 0)
            {
                foreach (var check in _checks)
                {
                    errors.AddRange(await check.CheckAsync(new SettingsChange(section.Name, defaults, admin) { Previous = before }, cancellationToken));
                }
            }

            if (errors.Count > 0)
            {
                RecordRefusal(admin, section.Name, "reset to defaults not valid: " + string.Join(", ", errors.Select(error => error.Field.Length == 0 ? section.Name : error.Field).Distinct()));
                return BrokerResponse.Ok(request.Id, new SettingsUpdateResult(null, errors));
            }

            if (ChangedMeanwhile(request, admin, section) is { } changedMeanwhile)
            {
                return changedMeanwhile;
            }

            if (StepUpRefusal(request, admin, section.Name, weaker, newStepUp) is { } noStepUp)
            {
                return noStepUp;
            }

            if (keys.Count > 0)
            {
                foreach (var written in keys)
                {
                    document.Remove(written);
                }

                if (Problems(document, section) is { Count: > 0 } problems)
                {
                    throw new InvalidOperationException($"The {section.Name} defaults wouldn't read back: {string.Join(" ", problems)}");
                }

                var text = PolicyJson.Serialize(document);
                _document.File.Write(text);
                _document.Apply(document, text);
                _reportedProblem = null;
                LogChanged(_logger, admin.Account.SamAccountName, section.Name, "reset to defaults");
                Report(new SettingsChange(section.Name, defaults, admin) { Previous = before });
            }

            return BrokerResponse.Ok(request.Id, new SettingsUpdateResult(DescribeSection(section, _document.Snapshot()), []));
        }
        finally
        {
            _gate.Release();
        }
    }

    /// <summary>Runs one of a section's actions for the admin.</summary>
    public async Task<BrokerResponse> RunActionAsync(BrokerRequest request, AdminSession admin, SettingsActionRequest input, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(input);
        if (Find(input.Section) is not { } section)
        {
            return BrokerResponse.Fail(request.Id, SettingsErrorCodes.UnknownSection, "This broker doesn't have that settings section. Reload the page.");
        }

        var action = _actions.FirstOrDefault(candidate =>
            string.Equals(candidate.Section, section.Name, StringComparison.OrdinalIgnoreCase) &&
            string.Equals(candidate.Info.Key, input.Action, StringComparison.Ordinal));
        return action is null
            ? BrokerResponse.Fail(request.Id, SettingsErrorCodes.UnknownAction, "This broker can't do that. Reload the page.")
            : BrokerResponse.Ok(request.Id, await action.RunAsync(admin, input.Input?.Trim(), cancellationToken));
    }

    /// <summary>Writes the audit event for a refused change.</summary>
    public void RecordRefusal(AdminSession admin, string section, string reason)
    {
        ArgumentNullException.ThrowIfNull(admin);
        LogRefused(_logger, admin.Account.SamAccountName, section, reason);
    }

    /// <summary>Whether policy.json names an admin group (<c>Admin:Group</c> written at all, whatever its value), as the file is now.</summary>
    public AdminGroupInPolicy AdminGroupState(out string? problem)
    {
        _gate.Wait();
        try
        {
            ReloadLocked();
            return AdminGroupStateLocked(out problem);
        }
        finally
        {
            _gate.Release();
        }
    }

    /// <summary>
    /// Writes <c>Admin:Group</c> for setup's first admin, only while policy.json names no admin group (a missing file names
    /// none). Everything is decided while holding the Settings lock: the file is read again, <paramref name="verify"/> (the
    /// caller's directory checks) runs, and the file is read once more right before writing, so a save or a hand edit made
    /// meanwhile wins and nothing is written. Logged as a change (event 8001) once written.
    /// </summary>
    /// <param name="verify">Returns null when the caller may choose the group, or the refusal.</param>
    public async Task<AdminGroupClaim> ClaimAdminGroupAsync(
        string account, string group, Func<CancellationToken, Task<AdminGroupClaim?>> verify, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(account);
        ArgumentNullException.ThrowIfNull(group);
        ArgumentNullException.ThrowIfNull(verify);
        await _gate.WaitAsync(cancellationToken);
        try
        {
            ReloadLocked();
            switch (AdminGroupStateLocked(out var problem))
            {
                case AdminGroupInPolicy.Written:
                    return AdminGroupClaim.Refused(SetupErrorCodes.AdminGroupSet,
                        "SHIP already has an admin group. Change it in Settings, Directory admin.", "policy.json already names an admin group");
                case AdminGroupInPolicy.Unknown:
                    return AdminGroupClaim.Refused(SettingsErrorCodes.FilePending,
                        $"{BrokerPolicy.FileName} on the domain controller can't be read as it is, so nothing was changed: {problem}",
                        $"{BrokerPolicy.FileName} can't be read: {problem}");
            }

            if (await verify(cancellationToken) is { } refused)
            {
                return refused;
            }

            string? text;
            try
            {
                text = _document.File.Read();
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                ReloadLocked();
                return AdminGroupClaim.Refused(SettingsErrorCodes.FilePending,
                    $"{BrokerPolicy.FileName} couldn't be read before saving, so nothing was changed. Try again.", $"{BrokerPolicy.FileName} couldn't be read before saving");
            }

            if (text != _document.Text)
            {
                // A hand edit (or another save) landed while the directory was checked: it wins, and the admin starts again.
                ReloadLocked();
                return AdminGroupClaim.Refused(SettingsErrorCodes.Conflict,
                    $"{BrokerPolicy.FileName} was changed while your choice was being checked, so nothing was saved. Reload and try again.",
                    $"{BrokerPolicy.FileName} was changed while the choice was being checked");
            }

            var document = _document.Snapshot();
            var admin = PolicyJson.FindSection(document, AdminPolicy.SectionName, out var keys) is JsonObject stored ? (JsonObject)stored.DeepClone() : [];
            admin[nameof(AdminPolicy.Group)] = group;
            foreach (var written in keys)
            {
                document.Remove(written);
            }

            document[SectionKey(keys, AdminPolicy.SectionName)] = admin;
            var section = Find(AdminPolicy.SectionName)!;
            if (Problems(document, section) is { Count: > 0 } problems)
            {
                return AdminGroupClaim.Refused(BrokerErrorCodes.InvalidRequest, "That group name can't be used. Pick the group from the list.", string.Join(" ", problems));
            }

            text = PolicyJson.Serialize(document);
            _document.File.Write(text);
            _document.Apply(document, text);
            _reportedProblem = null;
            var change = $"{nameof(AdminPolicy.Group)} = {JsonValue.Create(group).ToJsonString()} (setup)";
            LogChanged(_logger, account, AdminPolicy.SectionName, change);
            return AdminGroupClaim.Claimed;
        }
        finally
        {
            _gate.Release();
        }
    }

    // Anything that isn't clearly "no Admin:Group" (a file or section that can't be read, an Admin that isn't an object) is
    // unknown, never "none".
    private AdminGroupInPolicy AdminGroupStateLocked(out string? problem)
    {
        problem = _document.Problem ?? Unusable(_document.Configuration);
        if (problem is not null || _document.IsUnreadable || Find(AdminPolicy.SectionName) is not { } section)
        {
            problem ??= $"{BrokerPolicy.FileName} can't be read";
            return AdminGroupInPolicy.Unknown;
        }

        BindOrDefault(section, out problem);
        if (problem is not null)
        {
            return AdminGroupInPolicy.Unknown;
        }

        // Written nested ({ "Admin": { "Group": ... } }) or as a flattened name ({ "Admin:Group": ... }): the same setting.
        var document = _document.Snapshot();
        var group = ConfigurationPath.Combine(AdminPolicy.SectionName, nameof(AdminPolicy.Group));
        if (!PolicyJson.Flatten(document, out var data, out problem))
        {
            return AdminGroupInPolicy.Unknown;
        }

        if (data.Keys.Any(name => string.Equals(name, group, StringComparison.OrdinalIgnoreCase) ||
            name.StartsWith(group + ConfigurationPath.KeyDelimiter, StringComparison.OrdinalIgnoreCase)))
        {
            return AdminGroupInPolicy.Written;
        }

        if (PolicyJson.FindKey(document, AdminPolicy.SectionName) is { } key && document[key] is not JsonObject)
        {
            problem = "the Admin section isn't an object";
            return AdminGroupInPolicy.Unknown;
        }

        return AdminGroupInPolicy.None;
    }

    public void Dispose()
    {
        _watch.Dispose();
        _gate.Dispose();
    }

    // The change is saved; a feature's own audit event failing must not make it look as if it wasn't.
    private void Report(SettingsChange change)
    {
        foreach (var saved in _saved.Where(saved => string.Equals(saved.Section, change.Section, StringComparison.OrdinalIgnoreCase)))
        {
            try
            {
                saved.Saved(change);
            }
            catch (Exception ex) when (ex is not OutOfMemoryException)
            {
                LogReportFailed(_logger, ex, change.Section);
            }
        }
    }

    private void OnFileChanged()
    {
        // Runs on the file watcher's thread, where an exception would end the service.
        try
        {
            Reload();
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            LogRejected(_logger, ex, BrokerPolicy.FileName, ex.Message);
        }
    }

    private void ReloadLocked()
    {
        string? text;
        try
        {
            text = _document.File.Read();
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            Reject($"{BrokerPolicy.FileName} couldn't be read: {ex.Message}");
            return;
        }

        // After a start with a file that couldn't be read nothing is applied yet (Text is null), so a file deleted since then
        // also reads as null; it has to be applied (as the empty policy) rather than taken as unchanged.
        if (text == _document.Text && !_document.IsUnreadable)
        {
            // Unchanged, or the broker's own write, or a broken edit that has been undone.
            _document.Problem = null;
            _reportedProblem = null;
            return;
        }

        if (!PolicyJson.TryParse(text, out var document, out var problem))
        {
            Reject(problem!);
            return;
        }

        if (Problems(document) is { Count: > 0 } problems)
        {
            Reject(string.Join(" ", problems));
            return;
        }

        _document.Apply(document, text);
        _reportedProblem = null;
        LogReloaded(_logger, BrokerPolicy.FileName);
        Upgrade(_upgrades.Where(upgrade => upgrade.AfterEdits));
    }

    private void Reject(string problem)
    {
        _document.Problem = problem;
        if (problem != _reportedProblem)
        {
            LogRejected(_logger, null, BrokerPolicy.FileName, problem);
            _reportedProblem = problem;
        }
    }

    /// <summary>What's wrong with a document: settings that can't be read, or that break their own rules.</summary>
    private List<string> Problems(JsonObject document, Section? only = null)
    {
        if (!PolicyJson.Flatten(document, out var data, out var problem))
        {
            return [problem!];
        }

        var configuration = new ConfigurationBuilder().AddInMemoryCollection(data).Build();
        if (Unusable(configuration) is { } unusable)
        {
            return [unusable];
        }

        var problems = new List<string>();
        foreach (var section in _sections.Where(section => only is null || section == only))
        {
            object policy;
            try
            {
                policy = Bind(section, configuration);
            }
            catch (Exception ex) when (ex is InvalidOperationException or FormatException or ArgumentException or TargetInvocationException)
            {
                problems.Add(ex.Message);
                continue;
            }

            problems.AddRange(SettingValidation.Describe(section.Name, SettingValidation.Validate(section.Settings, policy)));
        }

        return problems;
    }

    // The file has a hand edit the broker refused: writing the file now would throw that edit away, so nothing is saved
    // until it's fixed or undone by hand (the next reload then clears the problem).
    private BrokerResponse? FilePending(BrokerRequest request, AdminSession admin, Section section)
    {
        if (_document.IsUnreadable || _document.Problem is not { } problem)
        {
            return null;
        }

        RecordRefusal(admin, section.Name, $"{BrokerPolicy.FileName} has a change the broker couldn't read");
        return BrokerResponse.Fail(request.Id, SettingsErrorCodes.FilePending,
            $"{BrokerPolicy.FileName} has a change the broker couldn't read: {problem} Fix or undo it by hand, then try again.");
    }

    // The checks wait on the directory, and the file may be edited by hand meanwhile; writing it (or a secret bound to the
    // new values) now would replace that edit unseen, and the watcher would then find nothing new to report. So read it
    // again right before writing, still holding the gate, and stop if it changed.
    private BrokerResponse? ChangedMeanwhile(BrokerRequest request, AdminSession admin, Section section)
    {
        string? text;
        try
        {
            text = _document.File.Read();
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            ReloadLocked();
            return FilePending(request, admin, section) ?? throw new IOException($"{BrokerPolicy.FileName} couldn't be read before saving.", ex);
        }

        if (text == _document.Text)
        {
            return null;
        }

        // Pick the edit up now, the way the watcher would, so the admin sees it (or why it can't be used).
        ReloadLocked();
        if (FilePending(request, admin, section) is { } pending)
        {
            return pending;
        }

        RecordRefusal(admin, section.Name, $"{BrokerPolicy.FileName} was changed while the change was being checked");
        return BrokerResponse.Fail(request.Id, SettingsErrorCodes.Conflict,
            $"{BrokerPolicy.FileName} was changed while your change was being checked, so nothing was saved. Reload to see the new settings, then make your change again.");
    }

    // A section that can't be read is never saved: the admin was shown no values, and saving would replace what's written.
    private BrokerResponse? Unreadable(BrokerRequest request, AdminSession admin, Section section)
    {
        BindOrDefault(section, out var problem);
        if (problem is null)
        {
            return null;
        }

        RecordRefusal(admin, section.Name, "its settings in " + BrokerPolicy.FileName + " can't be read");
        return BrokerResponse.Fail(request.Id, SettingsErrorCodes.Unreadable,
            $"These settings can't be saved here because what's in {BrokerPolicy.FileName} can't be read: {problem} Fix {BrokerPolicy.FileName} by hand, or reset this section to its defaults.");
    }

    private IEnumerable<Section> Visible() =>
        _sections.Where(section => section.Attribute is not null).OrderBy(section => section.Attribute!.Order).ThenBy(section => section.Attribute!.Title, StringComparer.Ordinal);

    private Section? Find(string? name) =>
        Visible().FirstOrDefault(section => string.Equals(section.Name, name, StringComparison.OrdinalIgnoreCase));

    private static object Bind(Section section, IConfiguration configuration)
    {
        var policy = Activator.CreateInstance(section.PolicyType)!;
        BrokerPolicy.Bind(configuration, section.Name, policy);
        return policy;
    }

    // A file that couldn't be read, or a section no feature knows, makes every section refuse.
    private string? Unusable(IConfiguration configuration) =>
        BrokerPolicy.Unusable(configuration, _sections.Select(section => section.Name));

    /// <summary>
    /// The section as it applies now; when it can't be read, or breaks its rules (only possible for what the service started
    /// with: reloads and saves never apply such values), its defaults and why. Its features refuse it the same way.
    /// </summary>
    private object BindOrDefault(Section section, out string? problem)
    {
        problem = Unusable(_document.Configuration);
        if (problem is not null)
        {
            return Activator.CreateInstance(section.PolicyType)!;
        }

        try
        {
            var policy = Bind(section, _document.Configuration);
            problem = SettingValidation.Problem(section.Name, section.Settings, policy);
            return problem is null ? policy : Activator.CreateInstance(section.PolicyType)!;
        }
        catch (Exception ex) when (ex is InvalidOperationException or FormatException or ArgumentException or TargetInvocationException)
        {
            problem = ex.Message;
            return Activator.CreateInstance(section.PolicyType)!;
        }
    }

    private string? Warning(string section)
    {
        var warnings = _notices
            .Where(notice => string.Equals(notice.Section, section, StringComparison.OrdinalIgnoreCase))
            .Select(notice => notice.Warning)
            .OfType<string>()
            .ToList();
        return warnings.Count == 0 ? null : string.Join(Environment.NewLine + Environment.NewLine, warnings);
    }

    private SettingsSection DescribeSection(Section section, JsonObject document)
    {
        var stored = PolicyJson.FindSection(document, section.Name, out _);
        var policy = BindOrDefault(section, out var problem);
        var defaults = Activator.CreateInstance(section.PolicyType)!;
        return new SettingsSection(
            section.Name,
            section.Attribute!.Title,
            section.Attribute.Description,
            section.Attribute.Order,
            PolicyJson.Version(stored),
            // A section that can't be read shows no values at all, rather than defaults that look like what's in force.
            [.. section.Settings.Select(setting => ToField(section.Name, setting, problem is null ? policy : null, defaults))],
            [.. _actions.Where(action => string.Equals(action.Section, section.Name, StringComparison.OrdinalIgnoreCase)).Select(action => action.Info)],
            problem,
            Warning(section.Name),
            PolicyJson.SectionKeys(document, section.Name).Count == 0 ? null : Written(section, stored as JsonObject),
            [.. _notices.Where(notice => string.Equals(notice.Section, section.Name, StringComparison.OrdinalIgnoreCase)).SelectMany(notice => notice.Rows)]);
    }

    // The name a section is written back under: the one it has in the file, or its own when it's only flattened names.
    private static string SectionKey(IReadOnlyList<string> keys, string section) =>
        keys.FirstOrDefault(key => string.Equals(key, section, StringComparison.OrdinalIgnoreCase)) ?? section;

    /// <summary>The section's settings written in policy.json, by their setting names (secrets are never written there).</summary>
    private static List<string> Written(Section section, JsonObject? stored) =>
        stored is null ? [] : [.. section.Settings.Where(setting => setting.IsStored && PolicyJson.FindKey(stored, setting.Key) is not null).Select(setting => setting.Key)];

    private SettingField ToField(string section, SettingDescriptor setting, object? owner, object defaults)
    {
        var defaultValue = SettingValues.ToJson(setting, setting.Property.GetValue(defaults));
        var secret = setting.IsSecret ? FindSecret(section, setting.Key) : null;
        var itemDefaults = setting.Children.Count > 0 ? Activator.CreateInstance(setting.ValueType)! : null;
        return new SettingField
        {
            Key = setting.Key,
            Label = setting.Label,
            Description = setting.Description,
            Group = setting.Group,
            Order = setting.Order,
            Kind = setting.Kind,
            Editor = setting.Editor,
            Optional = setting.Optional,
            Rules = SettingsSchema.RulesOf(setting),
            Choices = setting.Choices,
            Fields = itemDefaults is null ? null : [.. setting.Children.OrderBy(child => child.Order).Select(child => ToField(section, child, null, itemDefaults))],
            Default = setting.IsSecret ? null : ToElement(defaultValue),
            DefaultText = setting.IsSecret ? null : SettingValues.Describe(setting, defaultValue),
            Value = owner is null || setting.IsSecret ? null : ToElement(SettingValues.ToJson(setting, setting.Property.GetValue(owner))),
            IsSet = setting.IsSecret ? secret?.IsSet == true : null,
            CanStore = setting.IsSecret ? secret is not null : null,
        };
    }

    private static JsonElement? ToElement(JsonNode? node) => node is null ? null : JsonSerializer.SerializeToElement(node);

    private ISettingSecret? FindSecret(string section, string setting) =>
        _secrets.FirstOrDefault(secret =>
            string.Equals(secret.Section, section, StringComparison.OrdinalIgnoreCase) && string.Equals(secret.Setting, setting, StringComparison.OrdinalIgnoreCase));

    private static HashSet<string>? ReadKeepWritten(Section section, IReadOnlyList<string>? keys, List<SettingFieldError> errors)
    {
        if (keys is null)
        {
            return null;
        }

        var result = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        if (keys.Count > SettingsUpdateRequest.MaxKeepWritten)
        {
            errors.Add(new SettingFieldError(string.Empty, "Too many settings to keep."));
            return result;
        }

        foreach (var key in keys)
        {
            if (section.Settings.FirstOrDefault(setting => setting.IsStored && string.Equals(setting.Key, key, StringComparison.OrdinalIgnoreCase)) is { } setting)
            {
                result.Add(setting.Key);
            }
            else
            {
                errors.Add(new SettingFieldError(key ?? string.Empty, "This isn't a setting of this section."));
            }
        }

        return result;
    }

    private List<(ISettingSecret Secret, string? Value)> ReadSecrets(Section section, IReadOnlyList<SettingSecretChange>? changes, List<SettingFieldError> errors)
    {
        var result = new List<(ISettingSecret, string?)>();
        foreach (var change in changes ?? [])
        {
            var setting = section.Settings.FirstOrDefault(candidate => candidate.IsSecret && string.Equals(candidate.Key, change.Field, StringComparison.OrdinalIgnoreCase));
            var secret = setting is null ? null : FindSecret(section.Name, setting.Key);
            if (setting is null)
            {
                errors.Add(new SettingFieldError(change.Field ?? string.Empty, "This isn't a write-only setting."));
            }
            else if (secret is null)
            {
                errors.Add(new SettingFieldError(setting.Key, "This broker has nowhere to keep this setting."));
            }
            else if (change.Value is not null && !BrokerRequests.IsValidPassword(change.Value))
            {
                errors.Add(new SettingFieldError(setting.Key, $"Enter up to {BrokerRequests.MaxPasswordLength} characters."));
            }
            else if (change.Value is not null && secret.Problem(change.Value) is { } problem)
            {
                errors.Add(new SettingFieldError(setting.Key, problem));
            }
            else if (result.Any(entry => entry.Item1 == secret))
            {
                errors.Add(new SettingFieldError(setting.Key, "This setting was changed twice."));
            }
            else
            {
                result.Add((secret, change.Value));
            }
        }

        return result;
    }

    /// <summary>
    /// The section's new content for policy.json: settings that differ from their defaults, settings that were already
    /// written there or that <paramref name="keep"/> names (even at their defaults, so an explicit choice stays visible), plus
    /// settings of the policy class that Settings doesn't show, but never a secret. Names that aren't settings at all are left
    /// out, since policy.json refuses them; a null inside a group is left out too (it means "not set", and a null is refused
    /// where a value belongs).
    /// </summary>
    private static JsonObject WriteSection(Section section, object policy, JsonObject? stored, HashSet<string>? keep = null)
    {
        var defaults = Activator.CreateInstance(section.PolicyType)!;
        var result = new JsonObject();
        foreach (var setting in section.Settings.Where(setting => setting.IsStored))
        {
            var value = SettingValues.ToJson(setting, setting.Property.GetValue(policy));
            if (!JsonNode.DeepEquals(value, SettingValues.ToJson(setting, setting.Property.GetValue(defaults))))
            {
                // Cleared text whose default isn't empty is kept as "", because a missing setting means "the default".
                result[setting.Key] = WithoutNulls(value) ?? (setting.Kind == SettingKind.Text ? JsonValue.Create(string.Empty) : null);
            }
            else if (value is not null && (keep?.Contains(setting.Key) == true || (stored is not null && PolicyJson.FindKey(stored, setting.Key) is not null)))
            {
                result[setting.Key] = WithoutNulls(value);
            }
        }

        foreach (var (name, node) in stored ?? [])
        {
            var property = section.PolicyType.GetProperty(name, BindingFlags.Public | BindingFlags.Instance | BindingFlags.IgnoreCase);
            if (property?.SetMethod is { IsPublic: true } && property.GetCustomAttribute<RetiredSettingAttribute>() is null &&
                !section.Settings.Any(setting => string.Equals(setting.Key, name, StringComparison.OrdinalIgnoreCase)) && PolicyJson.FindKey(result, name) is null)
            {
                result[name] = node?.DeepClone();
            }
        }

        return result;
    }

    private static JsonNode? WithoutNulls(JsonNode? node)
    {
        switch (node)
        {
            case JsonObject group:
                foreach (var name in group.Where(entry => entry.Value is null).Select(entry => entry.Key).ToList())
                {
                    group.Remove(name);
                }

                foreach (var (_, child) in group)
                {
                    WithoutNulls(child);
                }

                break;
            case JsonArray items:
                foreach (var item in items)
                {
                    WithoutNulls(item);
                }

                break;
        }

        return node;
    }

    // Whether what would be saved asks someone to confirm less often than what is there now.
    private static bool AsksLessOften(object before, object after) => (before, after) switch
    {
        (AdminPolicy was, AdminPolicy now) => AdminPolicy.IsWeaker(was, now),
        (IEveryTimeAge was, IEveryTimeAge now) => now.EveryTimeAge > was.EveryTimeAge,
        _ => false,
    };

    // Puts back into what an import would save whatever is stronger now. True when anything was.
    internal static bool KeepStronger(object before, object after)
    {
        if (before is AdminPolicy was && after is AdminPolicy now)
        {
            return now.KeepStronger(was);
        }

        if (!AsksLessOften(before, after))
        {
            return false;
        }

        ((IEveryTimeAge)after).EveryTimeAge = ((IEveryTimeAge)before).EveryTimeAge;
        return true;
    }

    internal static bool AlwaysAsksFreshSignIn(string? section) => ConfirmGroups.ForSection(section) != ConfirmGroup.Accounts;

    /// <summary>
    /// Whether saving <paramref name="after"/> over <paramref name="before"/> in a sensitive section needs that section's group
    /// confirmed, which it does except for just turning "Confirm it's you" on, which only makes SHIP stricter.
    /// </summary>
    private static bool NeedsFreshSignIn(Section section, object before, object after, int secretsChanged)
    {
        if (!AlwaysAsksFreshSignIn(section.Name))
        {
            return false;
        }

        if (!string.Equals(section.Name, AdminPolicy.SectionName, StringComparison.Ordinal))
        {
            return true;
        }

        if (before is not AdminPolicy was || after is not AdminPolicy now || secretsChanged > 0 || (was.ConfirmItsYou && !now.ConfirmItsYou))
        {
            return true;
        }

        return section.Settings.Where(setting => setting.IsStored && setting.Key != nameof(AdminPolicy.ConfirmItsYou))
            .Any(setting => !JsonNode.DeepEquals(SettingValues.ToJson(setting, setting.Property.GetValue(before)), SettingValues.ToJson(setting, setting.Property.GetValue(after))));
    }

    /// <summary>What changed, for the audit log: names and new values, but for secrets only that they changed.</summary>
    private static List<string> Changes(Section section, object before, object after, List<(ISettingSecret Secret, string? Value)> secrets)
    {
        var changes = new List<string>();
        foreach (var setting in section.Settings.Where(setting => setting.IsStored))
        {
            var old = SettingValues.ToJson(setting, setting.Property.GetValue(before));
            var now = SettingValues.ToJson(setting, setting.Property.GetValue(after));
            if (!JsonNode.DeepEquals(old, now))
            {
                var text = now?.ToJsonString() ?? "(none)";
                changes.Add($"{setting.Key} = {(text.Length > MaxLoggedValueLength ? text[..MaxLoggedValueLength] + "..." : text)}");
            }
        }

        changes.AddRange(secrets.Select(entry => $"{entry.Secret.Setting} {(entry.Value is null ? "cleared" : "changed")}"));
        return changes;
    }

    private sealed record Section(Type PolicyType, string Name, SettingsSectionAttribute? Attribute, IReadOnlyList<SettingDescriptor> Settings);

    [LoggerMessage(EventId = 8060, Level = LogLevel.Information, Message = "The broker recorded a change in {File}, section {Section}.")]
    private static partial void LogRecorded(ILogger logger, string file, string section);

    [LoggerMessage(EventId = 8001, Level = LogLevel.Information, Message = "Settings changed by {Admin} in {Section}: {Changes}.")]
    private static partial void LogChanged(ILogger logger, string admin, string section, string changes);

    [LoggerMessage(EventId = 8002, Level = LogLevel.Warning, Message = "Settings change refused for {Admin} in {Section}: {Reason}.")]
    private static partial void LogRefused(ILogger logger, string admin, string section, string reason);

    [LoggerMessage(EventId = 8003, Level = LogLevel.Error, Message = "{File} changed, but the broker can't use it, so the last good settings stay in effect: {Problem}")]
    private static partial void LogRejected(ILogger logger, Exception? exception, string file, string problem);

    [LoggerMessage(EventId = 8004, Level = LogLevel.Information, Message = "{File} was changed outside Settings; the new settings apply now.")]
    private static partial void LogReloaded(ILogger logger, string file);

    [LoggerMessage(EventId = 8009, Level = LogLevel.Error, Message = "Settings in {Section} were saved, but the section's own audit event couldn't be written.")]
    private static partial void LogReportFailed(ILogger logger, Exception exception, string section);

    [LoggerMessage(EventId = 8013, Level = LogLevel.Information, Message = "An import by {Admin} kept the stronger \"Confirm it's you\" choices that were already set.")]
    private static partial void LogKeptStronger(ILogger logger, string admin);

    [LoggerMessage(EventId = 8011, Level = LogLevel.Warning, Message = "{File} couldn't be written to upgrade {Section}, so it stays as it is until the broker starts again.")]
    private static partial void LogUpgradeFailed(ILogger logger, Exception exception, string file, string section);

    [LoggerMessage(EventId = 8007, Level = LogLevel.Error, Message = "{File} has problems, so requests that need those settings may fail until it's fixed: {Problems}")]
    private static partial void LogStartupProblems(ILogger logger, string file, string problems);
}
