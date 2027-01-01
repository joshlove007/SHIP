using System.ComponentModel.DataAnnotations;
using System.Globalization;
using Ship.Broker.Core.Settings;
using Ship.Core.Dock;

namespace Ship.Broker.Core.Dock;

/// <summary>What a Dock host's search may cover.</summary>
public enum DockSearchScope
{
    /// <summary>Only SHIP's own pages the person may open.</summary>
    Pages,

    /// <summary>SHIP's pages, and users, groups and devices, found as the signed-in person with their rights.</summary>
    PagesAndDirectory,
}

/// <summary>
/// One home portal paired with SHIP (Dock protocol, §10): normally added by an admin approving the portal's Connect request
/// on SHIP's own pairing page, and removed with Unpair in Settings.
/// </summary>
/// <example>
/// <code>
/// { "Origin": "https://homepage.example.com", "Name": "HomePort", "Capabilities": [ "theme", "navigate", "sections" ],
///   "Search": "Pages", "AllowConsole": false, "AccountPages": false, "PairedAt": "2026-12-21T22:00:00Z", "PairedBy": "jane.admin" }
/// </code>
/// </example>
public sealed class DockHost : IValidatableObject
{
    /// <summary>The portal's origin, as https://host[:port] (http only to a private or loopback IP address).</summary>
    [Display(Name = "Origin", Description = "The portal's address, for example https://homepage.example.com, with nothing after the host name.", Order = 1)]
    [Required]
    [MaxLength(DockOrigin.MaxLength)]
    public string Origin { get; set; } = string.Empty;

    /// <summary>What the portal calls itself. Information only.</summary>
    [Display(Name = "Name", Order = 2)]
    [MaxLength(DockProtocol.Limits.MaxNameLength)]
    public string? Name { get; set; }

    /// <summary>The Dock capabilities SHIP allows this portal: theme, navigate, sections, badge, search, shortcuts, surfaces, status and changes.</summary>
    [Display(Name = "Capabilities", Description = "Any of theme, navigate, sections, badge, search, shortcuts, surfaces, status and changes. Anything not listed is ignored.", Order = 3)]
    [MaxLength(DockProtocol.Limits.MaxCapabilities)]
    public IReadOnlyList<string> Capabilities { get; set; } = [];

    /// <summary>
    /// The surfaces this portal may show on its own pages (Dock 1.1 §8.3), with the <c>surfaces</c> capability: account.profile,
    /// account.security, admin.user and admin.group (those two only with <see cref="AllowConsole"/> too). Default: none.
    /// </summary>
    [Display(Name = "Surfaces", Description = "Any of account.profile, account.security, admin.user and admin.group: small SHIP pages the portal shows on its own pages. They need the surfaces capability; admin.user and admin.group also need the admin console allowed.", Order = 9)]
    [MaxLength(DockProtocol.Limits.MaxSurfaces)]
    public IReadOnlyList<string> Surfaces { get; set; } = [];

    /// <summary>What its search covers, when search is allowed. Default: SHIP's pages only.</summary>
    [Display(Name = "Search covers", Description = "SHIP's pages only, or the directory too (users, groups and devices the person may see).", Order = 4)]
    public DockSearchScope Search { get; set; } = DockSearchScope.Pages;

    /// <summary>
    /// Lets the portal show the admin console and the helpdesk too (never beyond Ship__Hosting__FrameScope). Resetting other
    /// people's passwords and most of Settings only show there with <see cref="AccountPages"/> too, and everything else
    /// (LAPS and BitLocker keys, delegation, imports, deleting, bulk changes and the Settings that change who may do what)
    /// only with <see cref="AccountPages"/> and <see cref="FullApp"/>. Default: off.
    /// </summary>
    [Display(Name = "Allow the admin console", Description = "The admin console and the helpdesk inside this portal. Password resets for others and most Settings need account and password pages too. LAPS and BitLocker keys, delegation, imports, deleting, bulk changes and the Settings that decide who may do what also need \"Everything works inside the portal\".", Order = 5)]
    public bool AllowConsole { get; set; }

    /// <summary>
    /// Lets the portal show the pages that take a password (sign-in, change password, forgotten password, registration, set
    /// password) inside it. With <see cref="AllowConsole"/> too: password resets for others, new and copied users, family
    /// accounts and the Settings that don't change who may do what. Pairing, first-run setup and "Wasn't me" links never
    /// show in a frame. Missing means off, so existing pairings keep asking for passwords in SHIP's own window.
    /// </summary>
    [Display(Name = "Account and password pages", Description = "Sign-in, password changes and the other pages that take a password, inside this portal. Only for a portal you run on the same site as SHIP, over https. With the admin console allowed too: password resets for others, new and copied users, family accounts and most Settings.", Order = 6)]
    public bool AccountPages { get; set; }

    /// <summary>
    /// With <see cref="AllowConsole"/> and <see cref="AccountPages"/>: everything SHIP does works inside the portal, so it
    /// never sends people to SHIP's own window (pairing and Microsoft sign-in still open on their own). Dangerous changes
    /// made there ask the person to confirm it's them first. An admin turns it on here or on the pairing page; default: off.
    /// A pairing made before it existed where an admin allowed both gets it on once (<see cref="DockFullAppUpgrade"/>).
    /// </summary>
    [Display(Name = "Everything works inside the portal", Description = "With the admin console and account and password pages allowed: every page and action of SHIP works inside this portal, with a code or password asked before dangerous changes. Pairing and Microsoft sign-in still open on their own. Off: those parts open in SHIP's own window.", Order = 7)]
    public bool FullApp { get; set; }

    /// <summary>
    /// With <see cref="FullApp"/>: whether SHIP shows its "SHIP inside …" banner, with the security phrase, on the pages
    /// inside this portal. Default: on; missing means on, so earlier entries keep it.
    /// </summary>
    [Display(Name = "Show the security phrase inside the portal", Description = "Where everything works inside the portal: the banner naming the portal, with your security phrase, on SHIP's trust pages there. Off: no banner inside this portal, so nothing there tells SHIP's pages from a copy.", Order = 7)]
    public bool ShowSecurityPhrase { get; set; } = true;

    /// <summary>
    /// With <see cref="FullApp"/>: words SHIP shows on its trust pages inside this portal, never sent to it, so a copy stands
    /// out. SHIP picks them when empty (<see cref="DockSecurityPhrase"/>).
    /// </summary>
    [Display(Name = "Security phrase", Description = "Where everything works inside the portal, SHIP shows these words on its trust pages there, so you can tell them from a copy. SHIP picks them; change them to your own if you like. The portal never gets them.", Order = 8)]
    [MaxLength(MaxSecurityPhraseLength)]
    public string? SecurityPhrase { get; set; }

    public const int MaxSecurityPhraseLength = 100;

    /// <summary>Opening a SHIP page in the browser goes to this portal's SHIP tab instead. At most one host has it. Default: off.</summary>
    [Display(Name = "Always open SHIP inside this portal", Description = "Opening a SHIP page in a browser tab goes to SHIP's tab in this portal instead. Sign-in pages, password and security links from emails, and pages opened from the portal or from SHIP stay in SHIP; Settings and other sensitive pages too, unless everything works inside the portal. If the portal is down, add ?standalone=1 to a SHIP address to use SHIP by itself until you close the browser. Only one portal can have this on.", Order = 9)]
    public bool OpenInside { get; set; }

    /// <summary>SHIP's tab in the portal: a path on <see cref="Origin"/>, for <see cref="OpenInside"/>.</summary>
    [Display(Name = "SHIP's tab in the portal", Description = "The tab's path on the portal, like /tab/SHIP (use your tab's name, with %20 for a space). If your address bar shows /#SHIP, that's the same tab. Used with Always open SHIP inside this portal.", Order = 9)]
    [MaxLength(DockTab.MaxLength)]
    [SettingEditor(SettingEditor.PortalTab)]
    public string Tab
    {
        get => _tab;
        // A hash link to the tab (/#SHIP) is kept as its path; anything else stays as written, for Validate to judge.
        set => _tab = value is not null && DockTab.Normalize(value) is var path && path != value.Trim() ? path : value!;
    }

    private string _tab = DockTab.Default;

    /// <summary>When it was paired (ISO 8601). Information only.</summary>
    [Display(Name = "Paired at", Order = 10)]
    [MaxLength(40)]
    public string? PairedAt { get; set; }

    /// <summary>The admin who paired it. Information only.</summary>
    [Display(Name = "Paired by", Order = 11)]
    [MaxLength(256)]
    public string? PairedBy { get; set; }

    public IEnumerable<ValidationResult> Validate(ValidationContext validationContext)
    {
        if (DockOrigin.Parse(Origin) != Origin)
        {
            yield return new ValidationResult(
                "Use the portal's origin only, like https://homepage.example.com: https (http only to a private IP address), lowercase, nothing after the host name.",
                [nameof(Origin)]);
        }

        if (Name is not null && Name.Any(char.IsControl))
        {
            yield return new ValidationResult("Use plain text, on one line.", [nameof(Name)]);
        }

        if (SecurityPhrase is not null && SecurityPhrase.Any(char.IsControl))
        {
            yield return new ValidationResult("Use plain text, on one line.", [nameof(SecurityPhrase)]);
        }

        if (Capabilities.Any(token => !DockProtocol.Capabilities.All.Contains(token)) ||
            Capabilities.Distinct(StringComparer.Ordinal).Count() != Capabilities.Count)
        {
            yield return new ValidationResult(
                $"Use each of {string.Join(", ", DockProtocol.Capabilities.All)} at most once.", [nameof(Capabilities)]);
        }

        if (Surfaces.Any(name => !DockProtocol.SurfaceNames.All.Contains(name)) ||
            Surfaces.Distinct(StringComparer.Ordinal).Count() != Surfaces.Count)
        {
            yield return new ValidationResult(
                $"Use each of {string.Join(", ", DockProtocol.SurfaceNames.All)} at most once.", [nameof(Surfaces)]);
        }

        if (!AllowConsole && Surfaces.FirstOrDefault(DockProtocol.SurfaceNames.NeedsConsole) is { } adminSurface)
        {
            yield return new ValidationResult($"{adminSurface} needs Allow the admin console too.", [nameof(Surfaces)]);
        }

        if (!DockTab.IsValid(Tab))
        {
            yield return new ValidationResult(DockTab.Problem, [nameof(Tab)]);
        }

        if (PairedAt is not null && !DateTimeOffset.TryParse(PairedAt, CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out _))
        {
            yield return new ValidationResult("Use a date and time like 2026-12-21T22:00:00Z.", [nameof(PairedAt)]);
        }
    }
}

/// <summary>
/// The <c>Dock</c> section of the broker policy (<c>policy.json</c> on the DC): the home portals that may show SHIP inside
/// them, and what each may do. Kept here rather than on the portal, so a compromised portal can't add one by itself: a
/// change goes through Settings, which needs an admin with a recent sign-in. The portal adds these origins to the CSP's
/// <c>frame-ancestors</c> (next to <c>Ship__Hosting__FrameAncestors</c>).
/// </summary>
/// <example>
/// <code>
/// "Dock": {
///   "Hosts": [ { "Origin": "https://homepage.example.com", "Name": "HomePort", "Capabilities": [ "theme", "sections" ] } ]
/// }
/// </code>
/// </example>
[Settings.SettingsSection("Docking", Description = "Home portals that may show SHIP inside them (Dock protocol), and what each may do. A portal is added when an admin approves its Connect request.", Order = 77)]
public sealed class DockPolicy : IValidatableObject
{
    public const string SectionName = "Dock";

    /// <summary>Whether a settings section holds which portals may show SHIP and what they may do there.</summary>
    public static bool IsHostTrust(string? section) => string.Equals(section, SectionName, StringComparison.OrdinalIgnoreCase);

    /// <summary>What an admin is told when a change to the portals SHIP trusts has no new step-up of its own.</summary>
    public const string NewStepUpMessage = "Changing which portals may show SHIP needs you to confirm it's you, every time. Confirm it's you to continue.";

    public const int MaxHosts = 20;

    /// <summary>The paired portals. Default: none.</summary>
    [Display(Name = "Paired portals", Description = "Each may show SHIP in a frame. Inside a frame people can't see SHIP's address, so keep only portals you run.", Order = 1)]
    [MaxLength(MaxHosts)]
    public IReadOnlyList<DockHost> Hosts { get; set; } = [];

    public IEnumerable<ValidationResult> Validate(ValidationContext validationContext)
    {
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        for (var i = 0; i < Hosts.Count; i++)
        {
            if (Hosts[i] is { } host && !seen.Add(host.Origin))
            {
                yield return new ValidationResult("This portal is listed twice.", [$"{nameof(Hosts)}[{i}].{nameof(DockHost.Origin)}"]);
            }
        }

        var opening = Enumerable.Range(0, Hosts.Count).Where(i => Hosts[i]?.OpenInside == true).Skip(1);
        foreach (var i in opening)
        {
            yield return new ValidationResult(
                "SHIP can always open inside only one portal: turn this off on the others first.", [$"{nameof(Hosts)}[{i}].{nameof(DockHost.OpenInside)}"]);
        }
    }
}
