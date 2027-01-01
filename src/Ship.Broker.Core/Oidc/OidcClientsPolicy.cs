using System.ComponentModel.DataAnnotations;
using Ship.Broker.Core.Settings;

namespace Ship.Broker.Core.Oidc;

/// <summary>
/// One app that signs people in with SHIP (an OpenID Connect client), registered by an admin in Settings, Apps. Nothing about
/// it is decided by the app itself: there's no dynamic registration.
/// </summary>
/// <example>
/// <code>
/// { "ClientId": "homeport", "Name": "HomePort", "RedirectUris": [ "https://home.example.com/auth/callback" ],
///   "AllowedGroups": [ "Family" ], "AllowedScopes": [ "openid", "profile", "email", "groups" ],
///   "GroupClaimFilter": [ "HomePort-Admins", "Family" ], "RequireMfa": false, "HomePortal": true,
///   "ClientSecretHash": "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08" }
/// </code>
/// </example>
public sealed class OidcClient : IValidatableObject
{
    public const int MaxClientIdLength = 64;
    public const int MaxUris = 10;
    public const int MaxGroups = 20;
    public const int MaxClaimGroups = 50;

    /// <summary>The token <see cref="AllowedGroups"/> uses to let everyone who can sign in to SHIP use the app.</summary>
    public const string Everyone = "everyone";

    /// <summary>The app's client ID: letters, digits, <c>.</c>, <c>_</c>, <c>~</c> and <c>-</c>, starting with a letter or digit.</summary>
    [Display(Name = "Client ID", Description = "What the app sends as client_id, for example homeport. Letters, digits, dots, dashes and underscores.", Order = 1)]
    [Required]
    [StringLength(MaxClientIdLength)]
    [RegularExpression("^[A-Za-z0-9][A-Za-z0-9._~-]*$", ErrorMessage = "Use letters, digits, dots, dashes, underscores and tildes, starting with a letter or digit.")]
    public string ClientId { get; set; } = string.Empty;

    /// <summary>What the app is called, shown to people and admins.</summary>
    [Display(Name = "Name", Description = "What the app is called, for example HomePort.", Order = 2)]
    [Required]
    [StringLength(80)]
    public string Name { get; set; } = string.Empty;

    /// <summary>
    /// Where SHIP may send people back with a sign-in code, compared exactly: https only (http only to localhost, 127.0.0.1 or
    /// [::1], for setting an app up), with no wildcards and no fragment.
    /// </summary>
    [Display(Name = "Redirect URIs", Description = "The app's callback addresses, exactly as it sends them, for example https://home.example.com/auth/callback. https only (http only to localhost while setting up), no wildcards.", Order = 3)]
    [SettingEditor(SettingEditor.ExactText)]
    [MaxLength(MaxUris)]
    public IReadOnlyList<string> RedirectUris { get; set; } = [];

    /// <summary>Where SHIP may send people after signing out, with the same rules as <see cref="RedirectUris"/>.</summary>
    [Display(Name = "Sign-out redirect URIs", Description = "Where the app may send people after they sign out (post_logout_redirect_uri). Same rules as the redirect URIs.", Order = 4)]
    [SettingEditor(SettingEditor.ExactText)]
    [MaxLength(MaxUris)]
    public IReadOnlyList<string> PostLogoutRedirectUris { get; set; } = [];

    /// <summary>
    /// Where SHIP tells the app that someone signed out (back-channel logout). https only. Optional for a HomePort ticked
    /// <see cref="HomePortal"/>, whose address SHIP works out from its callback (<see cref="OidcHomePort"/>).
    /// </summary>
    [Display(Name = "Back-channel logout URI", Description = "Optional. Where SHIP tells the app that someone signed out of SHIP. https only. Leave it empty for HomePort: SHIP works it out.", Order = 5)]
    [StringLength(OidcUris.MaxLength)]
    public string? BackchannelLogoutUri { get; set; }

    /// <summary>
    /// Who may sign in to the app at all: AD groups (nested membership counts), or just <see cref="Everyone"/> for everyone
    /// who may sign in to SHIP. Required, so an app is never open to everyone by accident.
    /// </summary>
    [Display(Name = "Who may sign in", Description = "Groups whose members may use the app (nested membership counts). Required: write everyone, alone, to let everyone who can sign in to SHIP use it.", Order = 6)]
    [SettingEditor(SettingEditor.Group)]
    [MaxLength(MaxGroups)]
    public IReadOnlyList<string> AllowedGroups { get; set; } = [];

    /// <summary>What the app may ask for: <c>openid</c> (always), <c>profile</c>, <c>email</c> and <c>groups</c>.</summary>
    [Display(Name = "Scopes", Description = "Any of openid (always needed), profile, email and groups.", Order = 7)]
    [MaxLength(4)]
    public IReadOnlyList<string> AllowedScopes { get; set; } = [OidcScopes.OpenId, OidcScopes.Profile, OidcScopes.Email];

    /// <summary>
    /// The only groups the app may see in the <c>groups</c> claim. Required when <c>groups</c> is allowed, so an app never
    /// learns all of someone's groups.
    /// </summary>
    [Display(Name = "Groups the app may see", Description = "Only these groups appear in the groups claim. Required when the groups scope is allowed.", Order = 8)]
    [SettingEditor(SettingEditor.Group)]
    [MaxLength(MaxClaimGroups)]
    public IReadOnlyList<string> GroupClaimFilter { get; set; } = [];

    /// <summary>Only sign-ins that proved a second factor may use the app.</summary>
    [Display(Name = "Require a second factor", Description = "Only sign-ins with an authenticator code (or Microsoft's MFA, when trusted) may use the app.", Order = 9)]
    public bool RequireMfa { get; set; }

    /// <summary>This app is the household's home portal (at most one app). Used by a later release for SHIP's "Back to" link.</summary>
    [Display(Name = "Home portal", Description = "This app is your home portal, like HomePort. At most one app.", Order = 10)]
    public bool HomePortal { get; set; }

    /// <summary>
    /// The app may read the directory feed (docs/directory-feed.md): the people and groups it may see, read-only, with its own
    /// client secret and the scope <c>ship.directory.read</c>. Off unless an admin turns it on; confidential apps only (it needs a
    /// secret), and only for the same people and groups its sign-in shows it.
    /// </summary>
    [Display(Name = "Directory feed (read-only)", Description = "Lets this app read the people and groups it may see (the same ones as its sign-in: who may sign in, and its group filter) with its own client secret, for apps that keep their own user list. Read-only. Off unless you turn it on, and turning it off ends access at once.", Order = 11)]
    public bool DirectoryFeed { get; set; }

    /// <summary>
    /// The SHA-256 of the app's client secret, as 64 lowercase hex digits. The broker makes the secret (256 random bits) and
    /// shows it once; only this hash is kept. Set with New secret in Settings, never typed.
    /// </summary>
    /// <summary>
    /// The app may tell SHIP which of the sessions SHIP gave it a person is using, so their SHIP sign-in doesn't go idle while
    /// they use the app (suite contract C30, docs/session-activity.md): client credentials with the scope
    /// <c>ship.session.activity</c>. It moves only the idle timer of sessions SHIP gave this app; never a "Confirm it's you",
    /// never past a session's absolute end. Off unless an admin turns it on; confidential apps only.
    /// </summary>
    [Display(Name = "Keep SHIP sign-ins alive while people use this app", Description = "Lets this app's server tell SHIP, with its own client secret, when someone who signed in to it with SHIP is using it, so their SHIP sign-in doesn't end for being idle. Only for sessions SHIP gave this app; never longer than a SHIP sign-in lasts, and never counts as confirming it's you. Off unless you turn it on, and turning it off stops it at once.", Order = 12)]
    public bool SessionActivity { get; set; }

    [Display(Name = "Client secret (SHA-256)", Description = "Set with New secret below this list. SHIP keeps only this hash, never the secret.", Order = 13)]
    [SettingEditor(SettingEditor.ReadOnly)]
    [RegularExpression("^[0-9a-f]{64}$", ErrorMessage = "This isn't a SHA-256 hash SHIP made. Use New secret.")]
    public string? ClientSecretHash { get; set; }

    /// <summary>Whether the app is open to everyone who can sign in to SHIP.</summary>
    public bool AllowsEveryone => AllowedGroups is [var only] && IsEveryone(only);

    public IEnumerable<ValidationResult> Validate(ValidationContext validationContext)
    {
        if (string.IsNullOrWhiteSpace(Name) || Name.Any(char.IsControl))
        {
            yield return new ValidationResult("Give the app a name, as plain text on one line.", [nameof(Name)]);
        }

        // An empty hash written by hand would otherwise read as "has a secret".
        if (ClientSecretHash is { Length: 0 })
        {
            yield return new ValidationResult("Leave the hash out, or use New secret.", [nameof(ClientSecretHash)]);
        }

        if (RedirectUris.Count == 0)
        {
            yield return new ValidationResult("Add the app's redirect URI.", [nameof(RedirectUris)]);
        }

        foreach (var problem in UriProblems(RedirectUris, nameof(RedirectUris)).Concat(UriProblems(PostLogoutRedirectUris, nameof(PostLogoutRedirectUris))))
        {
            yield return problem;
        }

        if (BackchannelLogoutUri is not null && OidcUris.Problem(BackchannelLogoutUri, allowLoopbackHttp: false) is { } backchannel)
        {
            yield return new ValidationResult(backchannel, [nameof(BackchannelLogoutUri)]);
        }

        var groups = AllowedGroups.Select(group => group?.Trim() ?? string.Empty).ToList();
        if (groups.Count == 0)
        {
            yield return new ValidationResult("Name the groups whose members may use the app, or write everyone.", [nameof(AllowedGroups)]);
        }
        else if (groups.Any(group => group.Length == 0))
        {
            yield return new ValidationResult("Remove the empty group.", [nameof(AllowedGroups)]);
        }
        else if (groups.Count > 1 && groups.Any(IsEveryone))
        {
            yield return new ValidationResult("Use everyone on its own, or name groups.", [nameof(AllowedGroups)]);
        }

        if (AllowedScopes.Any(scope => !OidcScopes.All.Contains(scope, StringComparer.Ordinal)) ||
            AllowedScopes.Distinct(StringComparer.Ordinal).Count() != AllowedScopes.Count)
        {
            yield return new ValidationResult($"Use each of {string.Join(", ", OidcScopes.All)} at most once, in lowercase.", [nameof(AllowedScopes)]);
        }
        else if (!AllowedScopes.Contains(OidcScopes.OpenId, StringComparer.Ordinal))
        {
            yield return new ValidationResult("openid is always needed.", [nameof(AllowedScopes)]);
        }

        if (GroupClaimFilter.Any(string.IsNullOrWhiteSpace))
        {
            yield return new ValidationResult("Remove the empty group.", [nameof(GroupClaimFilter)]);
        }
        else if (AllowedScopes.Contains(OidcScopes.Groups, StringComparer.Ordinal) && GroupClaimFilter.Count == 0)
        {
            yield return new ValidationResult("Name the groups the app may see, since it may ask for groups.", [nameof(GroupClaimFilter)]);
        }

        if (DirectoryFeed && GroupClaimFilter.Count == 0)
        {
            yield return new ValidationResult("Name the groups the app may see before it can read the directory feed.", [nameof(DirectoryFeed)]);
        }

        if (SessionActivity && string.IsNullOrEmpty(ClientSecretHash))
        {
            yield return new ValidationResult("Only an app with a client secret can keep SHIP sign-ins alive. Make its secret first.", [nameof(SessionActivity)]);
        }

        if (DirectoryFeed && string.IsNullOrEmpty(ClientSecretHash))
        {
            yield return new ValidationResult("Only an app with a client secret can read the directory feed. Make its secret first.", [nameof(DirectoryFeed)]);
        }
    }

    private static bool IsEveryone(string group) => string.Equals(group.Trim(), Everyone, StringComparison.OrdinalIgnoreCase);

    private static IEnumerable<ValidationResult> UriProblems(IReadOnlyList<string> uris, string field)
    {
        if (uris.Distinct(StringComparer.Ordinal).Count() != uris.Count)
        {
            yield return new ValidationResult("An address is listed twice.", [field]);
        }

        foreach (var uri in uris)
        {
            if (OidcUris.Problem(uri, allowLoopbackHttp: true) is { } problem)
            {
                yield return new ValidationResult($"{uri}: {problem}", [field]);
            }
        }
    }
}

/// <summary>The scopes SHIP's provider knows.</summary>
public static class OidcScopes
{
    public const string OpenId = "openid";
    public const string Profile = "profile";
    public const string Email = "email";
    public const string Groups = "groups";

    public static readonly IReadOnlyList<string> All = [OpenId, Profile, Email, Groups];
}

/// <summary>
/// The <c>OidcClients</c> section of the broker policy (<c>policy.json</c> on the DC): SHIP as an OpenID Connect provider for
/// other apps. The issuer it signs for, the apps registered with it, and how its signing key is rotated. Kept here rather than
/// on the portal, so a compromised portal can't add an app or change who may use one. Broker mode only: in direct LDAP
/// mode the issuer can't be set and no app can be registered.
/// </summary>
/// <example>
/// <code>
/// "OidcClients": {
///   "Issuer": "https://ship.example.com",
///   "Clients": [ { "ClientId": "homeport", "Name": "HomePort", "RedirectUris": [ "https://home.example.com/auth/callback" ], "AllowedGroups": [ "Family" ] } ],
///   "KeyAnnouncePeriod": "7.00:00:00",
///   "RetiredKeyPeriod": "1.00:00:00"
/// }
/// </code>
/// </example>
[SettingsSection("Apps (sign in with SHIP)", Description = "SHIP as a sign-in provider (OpenID Connect) for your other apps, and its signing key. Needs the SHIP broker.", Order = 26)]
public sealed class OidcClientsPolicy : IValidatableObject
{
    public const string SectionName = "OidcClients";

    public const int MaxClients = 50;

    /// <summary>
    /// SHIP's address as apps know it, exactly the portal's <c>Ship__Hosting__PublicUrl</c> (for example
    /// <c>https://ship.example.com</c>): https, lowercase, nothing after the host name. The broker signs for this issuer only.
    /// Default: none, which leaves the provider off.
    /// </summary>
    [Display(Name = "Issuer", Description = "SHIP's public address, exactly as Ship__Hosting__PublicUrl, for example https://ship.example.com. The provider stays off until it's set.", Order = 1)]
    [StringLength(OidcUris.MaxLength)]
    public string? Issuer { get; set; }

    /// <summary>Opt in only when directory mail is independently verified; otherwise apps always get false.</summary>
    [Display(Name = "Directory email is verified", Description = "Only opt in when you independently verify directory mail. Otherwise SHIP always says email_verified is false.", Order = 5)]
    public bool EmailVerified { get; set; }

    /// <summary>The registered apps. Default: none.</summary>
    [Display(Name = "Apps", Description = "Each app that may sign people in with SHIP. Save a new app, then make its secret with New secret below.", Order = 2)]
    [MaxLength(MaxClients)]
    public IReadOnlyList<OidcClient> Clients { get; set; } = [];

    /// <summary>
    /// How long an announced signing key is published before Switch now is allowed, so apps that pin keys can add it first.
    /// Default: 7 days.
    /// </summary>
    [Display(Name = "Announce a new key for", Description = "After Prepare next key, how long SHIP waits before Switch now is allowed, so apps can pin the new key.", GroupName = "Signing key", Order = 3)]
    [Range(typeof(TimeSpan), "00:01:00", "90.00:00:00", ErrorMessage = "Choose between 1 minute and 90 days.")]
    public TimeSpan KeyAnnouncePeriod { get; set; } = TimeSpan.FromDays(7);

    /// <summary>
    /// How long a replaced signing key stays published, so tokens it signed can still be checked: at least the longest-lived
    /// token's lifetime. Default: 24 hours.
    /// </summary>
    [Display(Name = "Keep a replaced key for", Description = "After Switch now, how long the old key stays published so tokens it signed can still be checked.", GroupName = "Signing key", Order = 4)]
    [Range(typeof(TimeSpan), "01:00:00", "30.00:00:00", ErrorMessage = "Choose between 1 hour and 30 days.")]
    public TimeSpan RetiredKeyPeriod { get; set; } = TimeSpan.FromHours(24);

    /// <summary>The app with this client ID (exactly, as apps send it), or null.</summary>
    public OidcClient? Find(string? clientId) =>
        clientId is null ? null : Clients.FirstOrDefault(client => client is not null && string.Equals(client.ClientId, clientId, StringComparison.Ordinal));

    public IEnumerable<ValidationResult> Validate(ValidationContext validationContext)
    {
        if (Issuer is not null && OidcUris.IssuerProblem(Issuer) is { } issuer)
        {
            yield return new ValidationResult(issuer, [nameof(Issuer)]);
        }

        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var homePortals = 0;
        for (var i = 0; i < Clients.Count; i++)
        {
            if (Clients[i] is not { } client)
            {
                continue;
            }

            // Told apart exactly as apps send them, but two IDs that differ only in case would confuse everyone.
            if (!seen.Add(client.ClientId))
            {
                yield return new ValidationResult("Another app has this client ID.", [$"{nameof(Clients)}[{i}].{nameof(OidcClient.ClientId)}"]);
            }

            if (client.HomePortal && ++homePortals > 1)
            {
                yield return new ValidationResult("Only one app can be the home portal.", [$"{nameof(Clients)}[{i}].{nameof(OidcClient.HomePortal)}"]);
            }
        }

        if (Clients.Count > 0 && Issuer is null)
        {
            yield return new ValidationResult("Set the issuer before adding apps.", [nameof(Issuer)]);
        }
    }
}
