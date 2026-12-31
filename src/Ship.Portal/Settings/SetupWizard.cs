using System.Net;
using System.Net.Sockets;
using System.Text.Json.Nodes;
using Ship.Channel;
using Ship.Core.Network;

namespace Ship.Portal.Settings;

/// <summary>What a setup wizard step shows.</summary>
internal enum SetupStepKind
{
    SignIn,
    AdminGroup,
    Import,
    Section,
    More,
    Summary,
}

/// <summary>One step of the setup wizard.</summary>
/// <param name="Section">The policy section the step edits, if any (saved through Settings, like any change there).</param>
/// <param name="Tracked">Whether the step is on the "Finish setting up SHIP" checklist: done once the policy has what it sets.</param>
internal sealed record SetupStep(string Key, string Title, string Icon, SetupStepKind Kind, string? Section = null, bool Tracked = false);

/// <summary>
/// The setup wizard that follows pairing: its steps in order, and how far an install has got, worked out from the policy
/// itself (which sections, or settings, policy.json has), never from a file of its own. So an install configured by hand or
/// with an older SHIP picks up at the right step.
/// </summary>
internal static class SetupWizard
{
    public const string BasePath = "/setup/wizard";

    /// <summary>The cookie that hides the "Finish setting up SHIP" card on Home in this browser.</summary>
    public const string HiddenCookie = "ship_setup_hidden";

    public static readonly SetupStep SignIn = new("signin", "Sign in", MudBlazor.Icons.Material.Outlined.Login, SetupStepKind.SignIn);

    public static readonly SetupStep AdminGroup = new("admin", "Admin group", MudBlazor.Icons.Material.Outlined.AdminPanelSettings, SetupStepKind.AdminGroup, "Admin", Tracked: true);

    public static readonly SetupStep Import = new("import", "Import from PWM", MudBlazor.Icons.Material.Outlined.UploadFile, SetupStepKind.Import);

    public static readonly SetupStep Authenticator = new("signin-security", "Sign-in and authenticator", MudBlazor.Icons.Material.Outlined.PhonelinkLock, SetupStepKind.Section, "Authenticator", Tracked: true);

    public static readonly SetupStep Networks = new("admin-access", "Admin access", MudBlazor.Icons.Material.Outlined.Lan, SetupStepKind.Section, "Admin", Tracked: true);

    public static readonly SetupStep Recovery = new("recovery", "Password recovery", MudBlazor.Icons.Material.Outlined.LockReset, SetupStepKind.Section, "Recovery", Tracked: true);

    public static readonly SetupStep Registration = new("registration", "Registration", MudBlazor.Icons.Material.Outlined.PersonAdd, SetupStepKind.Section, "Registration", Tracked: true);

    public static readonly SetupStep Mail = new("mail", "Mail", MudBlazor.Icons.Material.Outlined.Email, SetupStepKind.Section, "Mail", Tracked: true);

    public static readonly SetupStep More = new("more", "More settings", MudBlazor.Icons.Material.Outlined.Tune, SetupStepKind.More);

    public static readonly SetupStep Summary = new("summary", "Summary", MudBlazor.Icons.Material.Outlined.Checklist, SetupStepKind.Summary);

    /// <summary>Every step, in the order the wizard goes through them.</summary>
    public static IReadOnlyList<SetupStep> Steps { get; } = [SignIn, AdminGroup, Import, Authenticator, Networks, Recovery, Registration, Mail, More, Summary];

    /// <summary>The sections the wizard's own steps edit; "More settings" lists the rest.</summary>
    public static IReadOnlySet<string> WizardSections { get; } =
        new HashSet<string>(Steps.Select(step => step.Section).OfType<string>(), StringComparer.OrdinalIgnoreCase);

    public static string PathOf(SetupStep step)
    {
        ArgumentNullException.ThrowIfNull(step);
        return $"{BasePath}/{step.Key}";
    }

    public static SetupStep? Find(string? key) => Steps.FirstOrDefault(step => string.Equals(step.Key, key, StringComparison.OrdinalIgnoreCase));

    public static SetupStep? Next(SetupStep step) => Steps.SkipWhile(candidate => candidate != step).Skip(1).FirstOrDefault();

    /// <summary>The step before, never back to signing in (that's done by being here).</summary>
    public static SetupStep? Previous(SetupStep step) => Steps.TakeWhile(candidate => candidate != step).LastOrDefault(candidate => candidate != SignIn);

    /// <summary>Which steps the policy shows are done. A section counts once policy.json has it, even as <c>{}</c>.</summary>
    public static SetupProgress Progress(IReadOnlyList<SettingsSection> sections)
    {
        ArgumentNullException.ThrowIfNull(sections);
        var admin = Section(sections, "Admin");
        var done = new HashSet<string>(StringComparer.Ordinal) { SignIn.Key };
        if (admin?.IsSettingWritten("Group") == true)
        {
            done.Add(AdminGroup.Key);
        }

        if (admin?.IsSettingWritten("AllowedNetworks") == true)
        {
            done.Add(Networks.Key);
        }

        foreach (var step in new[] { Authenticator, Recovery, Registration, Mail })
        {
            if (Section(sections, step.Section!)?.IsWritten == true)
            {
                done.Add(step.Key);
            }
        }

        // Importing is optional; once any later step is set up, there's no going back to it unasked.
        if (Steps.Any(step => step.Tracked && step != AdminGroup && done.Contains(step.Key)))
        {
            done.Add(Import.Key);
        }

        return new SetupProgress([.. Steps.Where(step => done.Contains(step.Key)).Select(step => step.Key)]);
    }

    /// <summary>
    /// The network to suggest for <c>Admin:AllowedNetworks</c>: the /24 (IPv4) or /64 (IPv6) around an address SHIP can vouch
    /// for, or null when there's none.
    /// </summary>
    public static string? SuggestNetwork(string? address)
    {
        if (NetworkRanges.ParseAddress(address) is not { } parsed)
        {
            return null;
        }

        var bytes = NetworkRanges.Normalize(parsed).GetAddressBytes();
        var prefix = bytes.Length == 4 ? 24 : 64;
        for (var bit = prefix; bit < bytes.Length * 8; bit++)
        {
            bytes[bit / 8] &= (byte)~(0x80 >> (bit % 8));
        }

        return $"{new IPAddress(bytes)}/{prefix}";
    }

    /// <summary>
    /// Who signing in asks for an authenticator code, as the policy has it: only while authenticator apps are on
    /// (<c>Enabled</c>) does <c>SignIn</c> count; otherwise it's <c>Off</c> (never), whatever <c>SignIn</c> says.
    /// </summary>
    public static string AuthenticatorChoice(bool enabled, string? signIn) => enabled && signIn is { Length: > 0 } value && value != "Off" ? value : "Off";

    /// <summary>
    /// What a step starts with where nothing is chosen yet: the option the wizard marks "(recommended)". Authenticator codes
    /// required for admins (so a stolen admin password alone isn't enough) while policy.json has no Authenticator section, and
    /// Settings and the console only from the admin's own network while <c>Admin:AllowedNetworks</c> isn't written. Nothing is
    /// written until the admin saves the step, and what an install has already set is never touched.
    /// </summary>
    /// <param name="address">The admin's address as SHIP can vouch for it, or null.</param>
    public static IReadOnlyDictionary<string, JsonNode?> Recommended(SetupStep step, SettingsSection details, string? address)
    {
        ArgumentNullException.ThrowIfNull(step);
        ArgumentNullException.ThrowIfNull(details);
        var defaults = new Dictionary<string, JsonNode?>();
        if (step == Authenticator && !details.IsWritten)
        {
            defaults["Enabled"] = JsonValue.Create(true);
            defaults["SignIn"] = JsonValue.Create("RequiredForAdmins");
        }
        else if (step == Networks && !details.IsSettingWritten("AllowedNetworks") && HomeNetwork(address) is { } range)
        {
            defaults["AllowedNetworks"] = new JsonArray(JsonValue.Create(range));
        }

        return defaults;
    }

    /// <summary>
    /// The network around an address that's safe to fill in unasked: a home or office one. An internet address changes, and
    /// limiting admins to the range it's in today could shut them out tomorrow; this computer itself would shut out the rest.
    /// An IPv4 address ending in .1 is a gateway rather than someone's device (Docker's NAT hides the real client behind one).
    /// </summary>
    private static string? HomeNetwork(string? address) =>
        NetworkRanges.ParseAddress(address) is { } parsed && NetworkRanges.IsPrivate(parsed) && !IPAddress.IsLoopback(parsed) &&
        !parsed.IsIPv6LinkLocal && !parsed.ToString().StartsWith("169.254.", StringComparison.Ordinal) &&
        !(parsed.AddressFamily == AddressFamily.InterNetwork && parsed.GetAddressBytes()[3] == 1)
            ? SuggestNetwork(address)
            : null;

    /// <summary>The summary line for the sign-in step, from both settings.</summary>
    public static string AuthenticatorSummary(bool enabled, string? signIn, string signInLabel) =>
        AuthenticatorChoice(enabled, signIn) != "Off" ? $"Ask for a code: {signInLabel}"
        : enabled ? "Never at sign-in; people may set up an app for password recovery"
        : "Never (authenticator apps are off)";

    /// <summary>
    /// The settings a section step shows right now, each with its own editor and error message, for a draft with
    /// <paramref name="enabled"/> and <paramref name="signIn"/> (and, on Admin access, <paramref name="restricting"/>). A
    /// save's errors on any other setting, including one a choice hides (such as Create accounts in while registration is
    /// off), are listed under the step instead, so they're never left out.
    /// </summary>
    public static IReadOnlyList<string> OnScreen(SetupStep step, bool enabled, string? signIn, bool restricting)
    {
        ArgumentNullException.ThrowIfNull(step);
        return step.Key switch
        {
            // Sign-in and whether apps are on are chosen with radio buttons and a switch, which show no error of their own.
            "signin-security" => AuthenticatorChoice(enabled, signIn) is "RequiredForAdmins" or "RequiredForEveryone" ? ["EnrollmentDeadline"] : [],
            "admin-access" => restricting ? ["AllowedNetworks"] : [],
            "recovery" => enabled ? ["Enabled", "EmailCode", "SecurityQuestions", "Authenticator", "MinimumOptionalMethods", "AllowedOus"] : ["Enabled"],
            "registration" => enabled ? ["Enabled", "CreateIn", "UpnSuffix", "RequireApproval", "VerifyRecoveryEmail"] : ["Enabled"],
            "mail" => ["Host", "Port", "Security", "From", "FromName", "Username", "Password"],
            _ => [],
        };
    }

    /// <summary>Why "only from networks I pick" can't be saved as it is: an empty list would mean anywhere.</summary>
    public static string? NetworksProblem(bool restrict, IReadOnlyList<string> networks)
    {
        ArgumentNullException.ThrowIfNull(networks);
        return restrict && networks.Count == 0
            ? "Add at least one network, or choose From anywhere. An empty list would let admins in from anywhere."
            : null;
    }

    /// <summary>
    /// The steps whose feature is off as the policy has it: no codes asked at sign-in, no password recovery, no registration,
    /// or no mail server.
    /// </summary>
    public static IReadOnlyList<string> SwitchedOff(IReadOnlyList<SettingsSection> sections)
    {
        ArgumentNullException.ThrowIfNull(sections);
        System.Text.Json.JsonElement? Value(SetupStep step, string key) =>
            Section(sections, step.Section!)?.Fields.FirstOrDefault(field => field.Key == key)?.Value;
        bool On(SetupStep step) => Value(step, "Enabled") is { ValueKind: System.Text.Json.JsonValueKind.True };
        string? Text(SetupStep step, string key) =>
            Value(step, key) is { ValueKind: System.Text.Json.JsonValueKind.String } text ? text.GetString() : null;

        var off = new List<string>();
        if (AuthenticatorChoice(On(Authenticator), Text(Authenticator, "SignIn")) == "Off")
        {
            off.Add(Authenticator.Key);
        }

        off.AddRange(new[] { Recovery, Registration }.Where(step => !On(step)).Select(step => step.Key));
        if (string.IsNullOrWhiteSpace(Text(Mail, "Host")))
        {
            off.Add(Mail.Key);
        }

        return off;
    }

    public static SettingsSection? Section(IReadOnlyList<SettingsSection> sections, string key) =>
        sections.FirstOrDefault(section => string.Equals(section.Key, key, StringComparison.OrdinalIgnoreCase));
}

/// <summary>How far setup has got: the keys of the steps the policy shows are done.</summary>
internal sealed record SetupProgress(IReadOnlyList<string> Done)
{
    public bool IsDone(SetupStep step)
    {
        ArgumentNullException.ThrowIfNull(step);
        return Done.Contains(step.Key, StringComparer.Ordinal);
    }

    /// <summary>The checklist's steps still to do, in order.</summary>
    public IReadOnlyList<SetupStep> Remaining => [.. SetupWizard.Steps.Where(step => step.Tracked && !IsDone(step))];

    public bool IsComplete => Remaining.Count == 0;

    /// <summary>Where the wizard picks up: the first step that isn't done, or the summary once everything is.</summary>
    public SetupStep ResumeAt =>
        SetupWizard.Steps.FirstOrDefault(step => step.Kind is SetupStepKind.AdminGroup or SetupStepKind.Import or SetupStepKind.Section && !IsDone(step))
        ?? SetupWizard.Summary;
}
