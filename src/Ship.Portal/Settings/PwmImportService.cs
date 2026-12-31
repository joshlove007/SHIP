using System.Collections.Concurrent;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Nodes;
using Ship.Channel;
using Ship.Portal.Auth;
using Ship.Portal.Broker;
using Ship.Portal.Components.Common;

namespace Ship.Portal.Settings;


/// <summary>
/// Importing settings from PWM. The broker reads the file and says what it would change; the preview is kept here, for the
/// browser session that uploaded it only, so the page can show it. Saving goes through the normal paths: settings.update for
/// the broker's sections (with its checks and audit) and the General page's checks for the portal's look.
/// </summary>
internal sealed class PwmImportService(
    BrokerClient broker, SettingsClient settings, AdminClient admin, BrandingStore branding, PwmImportPreviews previews, ClientAddress address, TimeProvider timeProvider)
{
    private const string StaleMessage = "These settings changed after the file was read, so nothing was saved here. Choose the file again to see the difference.";
    private static readonly TimeSpan KeepFor = TimeSpan.FromMinutes(30);
    private static readonly TimeSpan ReadTimeout = TimeSpan.FromSeconds(60);
    private const int MaxKept = 100;

    // Shared by the upload endpoint and the Settings page, which each get their own PwmImportService.
    private ConcurrentDictionary<string, Entry> _previews => previews.Items;

    /// <summary>Has the broker read <paramref name="file"/> and keeps the preview for this browser session.</summary>
    /// <returns>The preview's id, or the broker's error.</returns>
    public async Task<BrokerResult<string>> ReadAsync(ClaimsPrincipal user, byte[] file, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(file);
        if (SessionOf(user) is not { } session)
        {
            return new BrokerResult<string>(null, BrokerErrorCodes.InvalidSession, null);
        }

        var result = await broker.CallAsync<PwmImportPreview>(
            PwmImportOperations.Preview, new PwmImportRequest(ShipClaims.ToSessionRequest(user, address), file), cancellationToken, ReadTimeout);
        if (result.Value is not { } preview)
        {
            return new BrokerResult<string>(null, result.ErrorCode, result.ErrorMessage);
        }

        var now = timeProvider.GetUtcNow();
        Prune(now);
        var id = RandomNumberGenerator.GetHexString(32, lowercase: true);
        _previews[session] = new Entry(id, WithBranding(preview), now + KeepFor, branding.Current.Version);
        return new BrokerResult<string>(id, null, null);
    }

    /// <summary>The preview with this id, if it belongs to this browser session and hasn't expired.</summary>
    public PwmImportPreview? Find(ClaimsPrincipal user, string? id) => FindEntry(user, id)?.Preview;

    private Entry? FindEntry(ClaimsPrincipal user, string? id) =>
        SessionOf(user) is { } session && _previews.TryGetValue(session, out var entry) && entry.Id == id && entry.Expires > timeProvider.GetUtcNow()
            ? entry
            : null;

    /// <summary>Saves the picked changes. Each section is saved whole or not at all, with the broker's checks.</summary>
    /// <param name="smtpPassword">Saved with the mail settings when given; PWM's own is never imported.</param>
    /// <param name="stillAllowed">
    /// Inside a home portal's frame, whether its host may still import: asked before each section, and before the look (which
    /// the portal saves itself) after the broker has authorized it.
    /// </param>
    public async Task<PwmImportOutcome> ApplyAsync(
        ClaimsPrincipal user, string id, IReadOnlyCollection<string> picked, string? smtpPassword, CancellationToken cancellationToken,
        Func<bool>? stillAllowed = null)
    {
        ArgumentNullException.ThrowIfNull(picked);
        if (Find(user, id) is not { } preview)
        {
            return new PwmImportOutcome([new PwmImportSectionOutcome("Import from PWM", false, ["This preview has expired. Choose the file again."])]);
        }

        var chosen = preview.Changes.Where(change => picked.Contains(change.Id, StringComparer.Ordinal) && !change.Unchanged).ToList();
        var outcomes = new List<PwmImportSectionOutcome>();
        var saved = new HashSet<string>(StringComparer.Ordinal);
        var versions = new Dictionary<string, string>(StringComparer.Ordinal);
        PwmImportOutcome Refused()
        {
            outcomes.Add(new PwmImportSectionOutcome("Import from PWM", false,
                ["This portal can't do this any more. The rest wasn't imported; open SHIP in its own window to go on."]));
            Remember(user, id, saved, versions);
            return new PwmImportOutcome(outcomes);
        }

        foreach (var section in chosen.Where(change => change.Section != PwmImportChange.BrandingSection).GroupBy(change => change.Section, StringComparer.Ordinal))
        {
            if (stillAllowed?.Invoke() == false)
            {
                return Refused();
            }

            var (outcome, stop, version) = await SaveSectionAsync(user, section.Key, [.. section], smtpPassword, cancellationToken);
            if (outcome is null)
            {
                Remember(user, id, saved, versions);
                return new PwmImportOutcome(outcomes, stop);
            }

            outcomes.Add(outcome);
            if (outcome.Saved)
            {
                saved.UnionWith(section.Select(change => change.Id));
                versions[section.Key] = version!;
            }
        }

        if (chosen.Where(change => change.Section == PwmImportChange.BrandingSection).ToList() is { Count: > 0 } look)
        {
            var (allowed, errorCode) = await admin.AuthorizeChangeAsync(user, cancellationToken);
            if (!allowed && errorCode is BrokerErrorCodes.InvalidSession or AdminErrorCodes.ReauthenticationRequired or AdminErrorCodes.NotAdmin or AdminErrorCodes.OutsideAllowedNetworks)
            {
                Remember(user, id, saved, versions);
                return new PwmImportOutcome(outcomes, errorCode);
            }

            if (stillAllowed?.Invoke() == false)
            {
                return Refused();
            }

            var outcome = !allowed ? new PwmImportSectionOutcome("General", false, [Describe(errorCode, null)])
                : FindEntry(user, id)?.BrandingVersion != branding.Current.Version ? new PwmImportSectionOutcome("General", false, [StaleMessage])
                : SaveBranding(look);
            outcomes.Add(outcome);
            if (outcome.Saved)
            {
                saved.UnionWith(look.Select(change => change.Id));
            }
        }

        Remember(user, id, saved, versions);
        return new PwmImportOutcome(outcomes);
    }

    /// <returns>How it went, or the error that ends the import; and the section's new version once saved.</returns>
    private async Task<(PwmImportSectionOutcome? Outcome, string? Stop, string? Version)> SaveSectionAsync(
        ClaimsPrincipal user, string section, List<PwmImportChange> changes, string? smtpPassword, CancellationToken cancellationToken)
    {
        var title = changes[0].SectionTitle;
        // The version the preview was made from: if the section changed since, the broker refuses rather than overwrite it.
        if (changes[0].Version is not { } version)
        {
            return (new PwmImportSectionOutcome(title, false, [StaleMessage]), null, null);
        }

        var values = new JsonObject();
        foreach (var change in changes)
        {
            values[change.Setting] = JsonNode.Parse(change.Value.GetRawText());
        }

        IReadOnlyList<SettingSecretChange> secrets = section == "Mail" && !string.IsNullOrEmpty(smtpPassword) ? [new SettingSecretChange("Password", smtpPassword)] : [];
        var result = await settings.UpdateAsync(user, section, version, JsonSerializer.SerializeToElement(values), secrets, cancellationToken, imported: true);
        switch (result.Value)
        {
            case { Saved: true, Section: { } now }:
                return (new PwmImportSectionOutcome(title, true, result.Value.KeptStronger ? [SettingsTransfer.KeptStrongerNote] : []), null, now.Version);
            case { Errors: { Count: > 0 } errors }:
                return (new PwmImportSectionOutcome(title, false, [.. errors.Select(error => $"{LabelOf(error.Field, changes)}{error.Message}")]), null, null);
            default:
                if (Stops(result.ErrorCode))
                {
                    return (null, result.ErrorCode, null);
                }

                return (new PwmImportSectionOutcome(title, false, [result.ErrorCode switch
                {
                    SettingsErrorCodes.Conflict => StaleMessage,
                    _ => Describe(result.ErrorCode, result.ErrorMessage),
                }]), null, null);
        }
    }

    private PwmImportSectionOutcome SaveBranding(List<PwmImportChange> changes)
    {
        var current = branding.Current;
        var siteName = Text(changes, "SiteName") ?? current.SiteName;
        var accent = Text(changes, "AccentColor") ?? current.AccentColor;
        var problems = new List<string>();
        if (BrandingStore.Check(siteName, current.Tagline, accent) is { } problem)
        {
            problems.Add(problem);
        }
        else if (siteName != current.SiteName || accent != current.AccentColor)
        {
            branding.Save(siteName, current.Tagline, accent);
        }

        if (Text(changes, "Logo") is { } logo)
        {
            byte[] image;
            try
            {
                image = Convert.FromBase64String(logo);
            }
            catch (FormatException)
            {
                image = [];
            }

            if (branding.SaveLogo(image) is { } refused)
            {
                problems.Add("Logo: " + refused);
            }
        }

        return new PwmImportSectionOutcome("General", problems.Count == 0, problems);
    }

    /// <summary>Fills in what the portal's look is now, which only the portal knows.</summary>
    private PwmImportPreview WithBranding(PwmImportPreview preview)
    {
        var current = branding.Current;
        return preview with
        {
            Changes = [.. preview.Changes.Select(change =>
            {
                if (change.Section != PwmImportChange.BrandingSection)
                {
                    return change;
                }

                var (now, same) = change.Setting switch
                {
                    "SiteName" => (current.SiteName, string.Equals(current.SiteName, change.Value.GetString(), StringComparison.Ordinal)),
                    "AccentColor" => (current.AccentColor ?? "SHIP blue", string.Equals(current.AccentColor, change.Value.GetString(), StringComparison.OrdinalIgnoreCase)),
                    "Logo" => (current.LogoFile is null ? "SHIP's logo" : "Your uploaded logo", false),
                    _ => ((string?)null, false),
                };
                return change with { CurrentText = now, Unchanged = same, Recommended = change.Recommended && !same, ValueText = change.Setting == "Logo" ? "The image from PWM" : change.ValueText };
            })],
        };
    }

    /// <summary>
    /// Marks saved changes as done, so the page shows them as set, and moves the rest of a saved section to its new version
    /// (this import's own save isn't a change made by someone else).
    /// </summary>
    private void Remember(ClaimsPrincipal user, string id, HashSet<string> saved, Dictionary<string, string> versions)
    {
        if (saved.Count == 0 || SessionOf(user) is not { } session || !_previews.TryGetValue(session, out var entry) || entry.Id != id)
        {
            return;
        }

        var changes = entry.Preview.Changes.Select(change =>
        {
            var now = versions.TryGetValue(change.Section, out var version) ? change with { Version = version } : change;
            return saved.Contains(change.Id) ? now with { CurrentText = change.ValueText, Unchanged = true, Recommended = false } : now;
        });
        var brandingSaved = entry.Preview.Changes.Any(change => change.Section == PwmImportChange.BrandingSection && saved.Contains(change.Id));
        _previews[session] = entry with
        {
            Preview = entry.Preview with { Changes = [.. changes] },
            BrandingVersion = brandingSaved ? branding.Current.Version : entry.BrandingVersion,
        };
    }

    private static string? Text(List<PwmImportChange> changes, string setting) =>
        changes.FirstOrDefault(change => change.Setting == setting) is { Value.ValueKind: JsonValueKind.String } change ? change.Value.GetString() : null;

    private static string LabelOf(string field, List<PwmImportChange> changes)
    {
        if (field.Length == 0)
        {
            return string.Empty;
        }

        var key = field.Split('[', '.')[0];
        var label = key == "Password" ? "SMTP password" : changes.FirstOrDefault(change => string.Equals(change.Setting, key, StringComparison.OrdinalIgnoreCase))?.Label ?? key;
        return label + ": ";
    }

    private static bool Stops(string? errorCode) =>
        errorCode is BrokerErrorCodes.InvalidSession or AdminErrorCodes.ReauthenticationRequired or AdminErrorCodes.NotAdmin or AdminErrorCodes.ConsoleDisabled or AdminErrorCodes.OutsideAllowedNetworks;

    private static string Describe(string? errorCode, string? message) =>
        ShipText.Describe(errorCode, errorCode is SettingsErrorCodes.FilePending or SettingsErrorCodes.Unreadable ? message : "These settings couldn't be saved. Try again.");

    private static string? SessionOf(ClaimsPrincipal user) =>
        user.Identity?.IsAuthenticated == true && user.FindFirstValue(ShipClaims.PortalSession) is { Length: > 0 } session ? session : null;

    private void Prune(DateTimeOffset now)
    {
        foreach (var (key, entry) in _previews)
        {
            if (entry.Expires <= now)
            {
                _previews.TryRemove(key, out _);
            }
        }

        // Previews can hold a logo; never keep more than a handful of admins could need at once.
        foreach (var (key, _) in _previews.OrderBy(pair => pair.Value.Expires).Take(Math.Max(0, _previews.Count - MaxKept + 1)).ToList())
        {
            _previews.TryRemove(key, out _);
        }
    }

    /// <param name="BrandingVersion">The portal's look as the preview showed it, so a change made since isn't overwritten.</param>
    internal sealed record Entry(string Id, PwmImportPreview Preview, DateTimeOffset Expires, long BrandingVersion);
}

/// <summary>The PWM import previews kept for each browser session (<see cref="PwmImportService"/>), shared by every request and circuit.</summary>
internal sealed class PwmImportPreviews
{
    public ConcurrentDictionary<string, PwmImportService.Entry> Items { get; } = new(StringComparer.Ordinal);
}
