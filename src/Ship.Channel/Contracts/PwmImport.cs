using System.Text.Json;

namespace Ship.Channel;

/// <summary>
/// Importing settings from PWM: the broker reads a <c>PwmConfiguration.xml</c> (PWM 2.0) and says which SHIP settings it
/// would change and what it can't import, and why. Nothing is saved by reading it; the portal saves what the admin picks
/// through <see cref="SettingsOperations.Update"/>, with the same checks and audit as any other change. Like the rest of
/// Settings, it takes an admin's <see cref="SessionRequest"/> and needs a recent sign-in.
/// </summary>
public static class PwmImportOperations
{
    /// <summary><see cref="PwmImportRequest"/> → <see cref="PwmImportPreview"/>.</summary>
    public const string Preview = "settings.pwm-import.preview";
}

/// <summary><see cref="BrokerResponse.ErrorCode"/> values specific to the PWM import.</summary>
public static class PwmImportErrorCodes
{
    /// <summary>The file isn't a PWM configuration SHIP can read (not XML, unsafe XML such as a DTD, or another kind of file).</summary>
    public const string NotPwmConfiguration = "pwm_import_not_pwm";
}

/// <summary>Payload of <see cref="PwmImportOperations.Preview"/>: the file as uploaded.</summary>
public sealed record PwmImportRequest(SessionRequest Session, byte[] Configuration)
{
    /// <summary>The largest file the broker reads. PWM configurations are usually well under 1 MB.</summary>
    public const int MaxBytes = 2 * 1024 * 1024;

    // The file holds PWM's encrypted passwords; keep it out of logs and exceptions.
    public override string ToString() => $"{nameof(PwmImportRequest)} {{ Bytes = {Configuration?.Length ?? 0} }}";
}

/// <summary>What importing a PWM configuration would do.</summary>
/// <param name="PwmVersion">The PWM version that wrote the file, when it says.</param>
/// <param name="Changes">SHIP settings the import can set, one per setting.</param>
/// <param name="Notes">PWM settings SHIP read but doesn't import (with the reason), already matches, or never imports (secrets).</param>
/// <param name="Unused">Other PWM settings in the file, by key, that SHIP has nothing for. Their values are never sent back.</param>
public sealed record PwmImportPreview(
    string? PwmVersion,
    IReadOnlyList<PwmImportChange> Changes,
    IReadOnlyList<PwmImportNote> Notes,
    IReadOnlyList<string> Unused)
{
    // The logo can be large; nothing here is secret, but logs don't need it.
    public override string ToString() =>
        $"{nameof(PwmImportPreview)} {{ PwmVersion = {PwmVersion}, Changes = {Changes.Count}, Notes = {Notes.Count}, Unused = {Unused.Count} }}";
}

/// <summary>One SHIP setting the import would set.</summary>
/// <param name="Id">Identifies the change in the preview: <c>Section.Setting</c>.</param>
/// <param name="Section">
/// The settings section (for example <c>Recovery</c>), or <see cref="BrandingSection"/> for the portal's look, which the
/// portal keeps itself.
/// </param>
/// <param name="Setting">The setting's key in that section, for example <c>Enabled</c>.</param>
/// <param name="Value">The new value, in the same JSON shape <see cref="SettingsUpdateRequest.Values"/> takes.</param>
/// <param name="ValueText">The new value in words.</param>
/// <param name="CurrentText">The setting's value now, in words (null when it has none).</param>
/// <param name="From">The PWM settings it comes from.</param>
/// <param name="Note">Anything the admin should know before choosing it, such as a value the save would refuse.</param>
/// <param name="Recommended">Whether the preview picks it to start with.</param>
/// <param name="Unchanged">True when SHIP already has this value.</param>
/// <param name="Version">
/// The section's <see cref="SettingsSection.Version"/> when the file was read (null for <see cref="BrandingSection"/>). Saving
/// with it makes the broker refuse the import if the section changed since, instead of overwriting what's newer.
/// </param>
public sealed record PwmImportChange(
    string Id,
    string Section,
    string SectionTitle,
    string Setting,
    string Label,
    JsonElement Value,
    string ValueText,
    string? CurrentText,
    IReadOnlyList<string> From,
    string? Note,
    bool Recommended,
    bool Unchanged,
    string? Version = null)
{
    /// <summary>The portal's own look (site name, accent color, logo), saved like the General settings page does.</summary>
    public const string BrandingSection = "Branding";

    public override string ToString() => $"{nameof(PwmImportChange)} {{ Id = {Id}, Recommended = {Recommended}, Unchanged = {Unchanged} }}";
}

/// <summary>Why a PWM setting isn't imported, or that SHIP already does the same.</summary>
public enum PwmImportNoteKind
{
    /// <summary>SHIP can't import it (it has no such setting, or the value can't be used); <see cref="PwmImportNote.Reason"/> says what to do.</summary>
    NotImported,

    /// <summary>SHIP already works this way; nothing to change.</summary>
    AlreadyMatches,

    /// <summary>A secret (such as the SMTP password). SHIP never imports PWM's secrets, and never shows them.</summary>
    Secret,
}

/// <summary>A PWM setting SHIP read but doesn't import.</summary>
/// <param name="Area">Where it belongs, in SHIP's words (for example "Forgotten passwords").</param>
/// <param name="PwmSetting">The PWM setting's key, with its profile when it has one.</param>
/// <param name="PwmValue">PWM's value in a few words; never set for secrets.</param>
public sealed record PwmImportNote(string Area, string PwmSetting, string? PwmValue, string Reason, PwmImportNoteKind Kind = PwmImportNoteKind.NotImported);
