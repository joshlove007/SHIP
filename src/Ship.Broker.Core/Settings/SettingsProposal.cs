using Ship.Channel;

namespace Ship.Broker.Core.Settings;

/// <summary>What saving some values in a section would do, worked out without saving (see <see cref="SettingsService.Propose"/>).</summary>
/// <param name="Version">The section's <see cref="SettingsSection.Version"/> the proposal was worked out on; save with it, so a change made since is refused.</param>
/// <param name="Items">One per proposed setting the section has, in the order they were given.</param>
/// <param name="Errors">What the save would refuse, by setting path (empty for the section as a whole).</param>
public sealed record SettingsProposal(string Section, string Title, string Version, IReadOnlyList<SettingProposalItem> Items, IReadOnlyList<SettingFieldError> Errors);
