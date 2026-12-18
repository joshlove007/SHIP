using Ship.Channel;

namespace Ship.Broker.Core.PwmImport;

/// <summary>What a PWM configuration maps to in SHIP, before it's compared with SHIP's current settings.</summary>
/// <param name="Proposals">One per SHIP setting, in the order the preview shows them.</param>
/// <param name="Notes">PWM settings that aren't imported (and why), already match, or are secrets.</param>
/// <param name="Unused">Keys of the other PWM settings in the file, which SHIP has nothing for.</param>
public sealed record PwmImportPlan(string? PwmVersion, IReadOnlyList<PwmProposal> Proposals, IReadOnlyList<PwmImportNote> Notes, IReadOnlyList<string> Unused);
