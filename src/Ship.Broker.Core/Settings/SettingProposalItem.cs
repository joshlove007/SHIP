namespace Ship.Broker.Core.Settings;

/// <summary>One setting of a <see cref="SettingsProposal"/>.</summary>
/// <param name="Key">The setting's key, as the section names it.</param>
/// <param name="CurrentText">Its value now, in words (null when it has none).</param>
/// <param name="NewText">The proposed value, in words (null when it has none).</param>
/// <param name="Unchanged">The proposed value is the one it has now.</param>
/// <param name="IsUnset">Its value now is empty, or its default.</param>
public sealed record SettingProposalItem(string Key, string Label, string? CurrentText, string? NewText, bool Unchanged, bool IsUnset);
