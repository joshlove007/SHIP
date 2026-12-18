using System.Globalization;
using Ship.Broker.Core.Admin;
using Ship.Broker.Core.Settings;
using Ship.Channel;

namespace Ship.Broker.Core.Questions;

/// <summary>"Check the answer key" on the Security questions settings: whether the pepper exists on this DC, and since when.</summary>
public sealed class AnswerPepperAction(IAnswerPepper pepper) : ISettingsAction
{
    public const string Key = "check-answer-key";

    public string Section => SecurityQuestionsPolicy.SectionName;

    public SettingsActionInfo Info { get; } = new(
        Key, "Check the answer key", "The secret on this domain controller that protects answers saved by SHIP.");

    public Task<SettingsActionResult> RunAsync(AdminSession admin, string? input, CancellationToken cancellationToken)
    {
        var status = pepper.Status;
        var result = !status.Persistent
            ? new SettingsActionResult(false, "This broker keeps the key in memory only, so answers saved by SHIP stop working when it restarts.")
            : status.CreatedAt is { } created
                ? new SettingsActionResult(true, string.Create(CultureInfo.InvariantCulture,
                    $"The key is on this domain controller, created {created:MMM d, yyyy}. If it's lost (for example the DC is rebuilt), users set up their questions again."))
                : new SettingsActionResult(true, "No key yet. The broker creates it when the first user saves answers.");
        return Task.FromResult(result);
    }
}