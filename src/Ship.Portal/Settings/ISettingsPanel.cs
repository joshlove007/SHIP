using System.Security.Claims;
using Ship.Channel;

namespace Ship.Portal.Settings;

/// <summary>
/// Extra things the portal shows on a settings section, under its settings: read-only values (for example a redirect URI to
/// register somewhere else, with a copy button), links (for example a certificate download) and actions (for example
/// "Send test email"). A feature registers one with <c>services.AddSingleton&lt;ISettingsPanel, ...&gt;()</c> for its section
/// key; the Settings page renders it without knowing the feature. The broker's own section actions are shown the same way.
/// </summary>
public interface ISettingsPanel
{
    /// <summary>The broker policy section this belongs to, for example <c>EntraSignIn</c>.</summary>
    string Section { get; }

    /// <summary>What to show for this admin, or null for nothing.</summary>
    Task<SettingsPanelContent?> DescribeAsync(SettingsPanelContext context, CancellationToken cancellationToken);
}

/// <param name="User">The signed-in admin.</param>
/// <param name="BaseUri">The site's address as the admin reached it, for example <c>https://passwords.example.com/</c>.</param>
public sealed record SettingsPanelContext(ClaimsPrincipal User, Uri BaseUri);

/// <summary>A block of extras on a settings section.</summary>
public sealed record SettingsPanelContent(
    string Title,
    string? Description = null,
    IReadOnlyList<SettingsInfoItem>? Items = null,
    IReadOnlyList<SettingsLink>? Links = null,
    IReadOnlyList<SettingsPanelAction>? Actions = null,
    string? Warning = null);

/// <summary>A read-only value, such as a thumbprint, with a copy button.</summary>
public sealed record SettingsInfoItem(string Label, string Value, string? Help = null, bool Copyable = true);

/// <summary>A link, such as a download from an admin-only endpoint.</summary>
public sealed record SettingsLink(string Label, string Href, string? Icon = null, bool Download = false);

/// <summary>A button that runs something and reports how it went. With an input label, the admin is asked for one value first.</summary>
/// <param name="NeedsSavedSettings">When true, the button waits until unsaved changes are saved (it would test the old ones).</param>
/// <param name="Live">It does real work rather than test something (for example sending reminders), so the admin is asked first.</param>
/// <param name="Changes">It changes settings through its own dialog, so inside a home portal's frame it needs the same step-up as <paramref name="Live"/>.</param>
public sealed record SettingsPanelAction(
    string Label,
    Func<SettingsPanelContext, string?, CancellationToken, Task<SettingsActionResult>> RunAsync,
    string? Description = null,
    string? InputLabel = null,
    string? InputType = null,
    bool NeedsSavedSettings = true,
    bool Live = false,
    bool Changes = false);
