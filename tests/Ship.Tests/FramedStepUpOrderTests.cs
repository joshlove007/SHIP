using System.Text.RegularExpressions;

namespace Ship.Tests.Hosting;

/// <summary>
/// Inside a home portal's frame, authorization and the host's grant are checked after the last dialog, right before the
/// change (FramedStepUp). The broker authorizes its own changes and every step-up method checks the grant; a change the
/// portal makes itself has to go through ConfirmPortalChangeAsync, which also asks the broker to authorize it afterwards.
/// These read the portal's source, so a new caller that gets it wrong fails here.
/// </summary>
public class FramedStepUpOrderTests
{
    // Every place that asks for step-up, and who authorizes its change. A new one fails until it's added: use
    // ConfirmPortalChangeAsync for a change the portal makes itself (no broker operation authorizes it).
    private static readonly Dictionary<string, string> Known = new(StringComparer.Ordinal)
    {
        // Broker operations on the person's own account, the console and Settings.
        ["Components/Admin/AdminPageBase.cs"] = "Confirm ConfirmDangerous",
        ["Components/Pages/Helpdesk/HelpdeskUser.razor"] = "Confirm",
        ["Components/Pages/MyFamily.razor"] = "Confirm",
        ["Components/Pages/SettingsPage.razor"] = "Confirm ConfirmDangerous",
        ["Components/Pages/SetupWizardPage.razor"] = "ConfirmDangerous",
        ["Components/Profile/AuthenticatorCard.razor"] = "Confirm",
        ["Components/Profile/PushChannelCard.razor"] = "Confirm",
        ["Components/Profile/SecurityQuestionsCard.razor"] = "Confirm",
        ["Components/Setup/WizardSectionStep.razor"] = "ConfirmDangerous",
        // Settings panel actions call the broker, or authorize inside the action.
        ["Components/Settings/SettingsPanelView.razor"] = "Confirm ConfirmDangerous",
        // The broker authorizes each section; the import authorizes the look itself and checks the host before each save.
        ["Components/Settings/PwmImportSettings.razor"] = "ConfirmDangerous",
        // Importing a settings file is settings.update section by section, and checks the host before each save.
        ["Components/Settings/SettingsTransferPanel.razor"] = "ConfirmDangerous",
        // The portal's own changes; the logo upload's endpoint authorizes it.
        ["Components/Settings/GeneralSettings.razor"] = "ConfirmDangerous ConfirmPortalChange",
        ["Components/Settings/ModeSettings.razor"] = "ConfirmPortalChange",
        ["Components/Settings/BrokerConnectionSettings.razor"] = "ConfirmPortalChange",
        ["Components/Settings/DirectLdapConnectionSettings.razor"] = "ConfirmPortalChange",
    };

    // What the portal changes itself from a component.
    private static readonly Regex PortalChange = new(@"\b(Trust\.Forget|DirectLdap\.Stop|Branding\.Save|Branding\.RemoveLogo|Modes\.SaveIfUnchanged)\s*\(");

    private static readonly Regex StepUpCall = new(@"\bStepUp\.(Confirm|ConfirmDangerous|ConfirmPortalChange)Async\s*\(");

    private static readonly Regex Authorization = new(@"\b(Authorize\w*Async)\s*\(");

    private static readonly Regex MethodStart = new(@"^    (\[|private|public|protected|internal)[^=]*\(");

    [Fact]
    public void Every_step_up_is_a_known_one()
    {
        var found = Sources()
            .Select(source => (source.Path, Calls: string.Join(' ', StepUpCall.Matches(source.Text).Select(match => match.Groups[1].Value).Distinct().Order(StringComparer.Ordinal))))
            .Where(source => source.Calls.Length > 0)
            .ToDictionary(source => source.Path, source => source.Calls, StringComparer.Ordinal);

        Assert.Equal(Known.OrderBy(pair => pair.Key, StringComparer.Ordinal), found.OrderBy(pair => pair.Key, StringComparer.Ordinal));
    }

    [Fact]
    public void The_portals_own_changes_come_right_after_the_shared_check()
    {
        var changes = 0;
        foreach (var (path, method) in Methods())
        {
            for (var line = 0; line < method.Count; line++)
            {
                if (!PortalChange.IsMatch(method[line]))
                {
                    continue;
                }

                changes++;
                var check = method.FindLastIndex(line, text => text.Contains("StepUp.ConfirmPortalChangeAsync(", StringComparison.Ordinal));
                Assert.True(check >= 0, $"{path}: \"{method[line].Trim()}\" needs StepUp.ConfirmPortalChangeAsync before it.");
                Assert.True(!method.Skip(check + 1).Take(line - check).Any(text => text.Contains("await ", StringComparison.Ordinal)),
                    $"{path}: nothing may be awaited between ConfirmPortalChangeAsync and \"{method[line].Trim()}\".");
            }
        }

        // General settings (save, remove logo), the mode, unpairing the broker and turning direct LDAP off.
        Assert.Equal(5, changes);
    }

    [Fact]
    public void Nothing_is_authorized_before_a_step_up_dialog()
    {
        foreach (var (path, method) in Methods())
        {
            var dialog = method.FindIndex(StepUpCall.IsMatch);
            if (dialog < 0)
            {
                continue;
            }

            // What runs before it: the lines above, and the start of its own line.
            var early = method.Take(dialog).Append(method[dialog][..StepUpCall.Match(method[dialog]).Index]).FirstOrDefault(Authorization.IsMatch);

            Assert.True(early is null, $"{path}: \"{early?.Trim()}\" runs before a step-up dialog, which can stay open; pass it to ConfirmPortalChangeAsync.");
        }
    }

    [Fact]
    public void A_framed_change_is_recorded_for_what_was_sent_not_the_page_shown_now()
    {
        // The page can move on (another Id, a field cleared) while the change is on its way.
        var current = new Regex(@"(RecordFramedAsync|FramedAudit\.Record)\(.*\{(Id|_\w+)\b");

        foreach (var (path, text) in Sources())
        {
            Assert.True(!current.IsMatch(text), $"{path}: \"{current.Match(text).Value}\" records the page's current value; use what was sent.");
        }
    }

    // Each component's methods, a method's lines running to the next one's signature.
    private static IEnumerable<(string Path, List<string> Lines)> Methods()
    {
        foreach (var (path, text) in Sources())
        {
            var method = new List<string>();
            foreach (var line in text.Split('\n'))
            {
                if (MethodStart.IsMatch(line))
                {
                    yield return (path, method);
                    method = [];
                }

                method.Add(line);
            }

            yield return (path, method);
        }
    }

    private static IEnumerable<(string Path, string Text)> Sources()
    {
        var directory = new DirectoryInfo(AppContext.BaseDirectory);
        while (!File.Exists(Path.Combine(directory!.FullName, "Ship.slnx")))
        {
            directory = directory.Parent;
        }

        var portal = Path.Combine(directory.FullName, "src", "Ship.Portal", "Components");
        return Directory.EnumerateFiles(portal, "*", SearchOption.AllDirectories)
            .Where(file => file.EndsWith(".razor", StringComparison.Ordinal) || file.EndsWith(".cs", StringComparison.Ordinal))
            .Select(file => ("Components/" + Path.GetRelativePath(portal, file).Replace('\\', '/'), File.ReadAllText(file)));
    }
}
