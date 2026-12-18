namespace Ship.Portal.Settings;

/// <summary>How saving one section of a PWM import went.</summary>
/// <param name="Problems">Why the section wasn't saved (nothing in it was), in words.</param>
internal sealed record PwmImportSectionOutcome(string Title, bool Saved, IReadOnlyList<string> Problems);