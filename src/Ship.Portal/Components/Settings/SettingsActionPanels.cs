using Ship.Channel;
using Ship.Portal.Settings;

namespace Ship.Portal.Components.Settings;

/// <summary>
/// Splits a section's actions into tests (they check the saved settings and change nothing: a test email, a preview, a
/// lookup) and the few that do real work (sending every due reminder now), so the two never sit side by side looking alike.
/// Real work also asks first.
/// </summary>
public static class SettingsActionPanels
{
    /// <summary>Actions that do real work rather than check something. Anything not listed here is a test.</summary>
    private static readonly HashSet<string> LiveActions = new(StringComparer.Ordinal) { "send-reminders", "run-cleanup" };

    public const string TestsTitle = "Test these settings";

    public const string LiveTitle = "Run now";

    public static bool IsLive(string actionKey) => LiveActions.Contains(actionKey);

    public static List<SettingsPanelContent> Build(
        IEnumerable<SettingsActionInfo> actions, Func<string, string?, CancellationToken, Task<SettingsActionResult>> run)
    {
        ArgumentNullException.ThrowIfNull(actions);
        ArgumentNullException.ThrowIfNull(run);
        var all = actions.ToList();
        var panels = new List<SettingsPanelContent>();
        var tests = all.Where(action => !IsLive(action.Key)).ToList();
        if (tests.Count > 0)
        {
            panels.Add(new SettingsPanelContent(
                TestsTitle,
                "Tests use the saved settings and never change anything.",
                Actions: [.. tests.Select(action => Action(action, run, live: false))]));
        }

        var live = all.Where(action => IsLive(action.Key)).ToList();
        if (live.Count > 0)
        {
            panels.Add(new SettingsPanelContent(
                LiveTitle,
                "Not a test: this does the real thing right away, with the saved settings. You'll be asked first.",
                Actions: [.. live.Select(action => Action(action, run, live: true))]));
        }

        return panels;
    }

    private static SettingsPanelAction Action(SettingsActionInfo action, Func<string, string?, CancellationToken, Task<SettingsActionResult>> run, bool live) =>
        new(action.Label, (_, input, cancellationToken) => run(action.Key, input, cancellationToken), action.Description, action.InputLabel, action.InputType, Live: live);
}
