namespace Ship.Portal.Settings;

/// <summary>How saving the picked changes of a PWM import went, section by section.</summary>
/// <param name="ErrorCode">Set when nothing more could be done for this session (it ended, needs a recent sign-in, or isn't an admin).</param>
internal sealed record PwmImportOutcome(IReadOnlyList<PwmImportSectionOutcome> Sections, string? ErrorCode = null);