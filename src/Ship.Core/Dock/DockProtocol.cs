namespace Ship.Core.Dock;

/// <summary>
/// Every name the Dock protocol (OwnWaters-Dock protocol.md, wire version 1) puts on the wire, in the manifest or in the pairing
/// address, in one place: if the protocol is renamed, this file and its JavaScript twin (wwwroot/js/dock-protocol.js) are
/// all that change. SHIP-only addresses (where its pairing page lives) are in the portal, not here.
/// </summary>
public static class DockProtocol
{
    /// <summary>The wire versions SHIP speaks.</summary>
    public static readonly IReadOnlyList<int> SupportedVersions = [1];

    /// <summary>The envelope field that carries the wire version, and the prefix of every message type.</summary>
    public const string EnvelopeField = "dock";

    public const string TypePrefix = "dock:";

    /// <summary>The iframe name a host gives the frame: a hint (never a grant) that a host will likely answer.</summary>
    public const string FrameNameHint = "dock-v1";

    /// <summary>Where the app manifest is served (anonymous, static).</summary>
    public const string ManifestPath = "/.well-known/dock-app.json";

    public const int ManifestVersion = 1;

    /// <summary>The header a host's status read carries (§8.4), and its one value.</summary>
    public const string RequestHeader = "Dock-Request";

    public const string RequestHeaderValue = "1";

    /// <summary>The <c>ids</c> value for the signed-in person's own status (§8.4).</summary>
    public const string StatusSelf = "self";

    /// <summary>The capability tokens (§5).</summary>
    public static class Capabilities
    {
        public const string Theme = "theme";
        public const string Navigate = "navigate";
        public const string Sections = "sections";
        public const string Badge = "badge";
        public const string Search = "search";
        public const string Shortcuts = "shortcuts";

        /// <summary>Surface frames (§8.3), granted per surface at pairing. Since 1.1.</summary>
        public const string Surfaces = "surfaces";

        public const string Status = "status";

        /// <summary><c>dock:changed</c>: a hint that SHIP saved a user or group (§8.2). Since 1.5.</summary>
        public const string Changes = "changes";

        /// <summary>All of them, in the order the approval page lists them.</summary>
        public static readonly IReadOnlyList<string> All = [Theme, Navigate, Sections, Badge, Search, Shortcuts, Surfaces, Status, Changes];
    }

    /// <summary>The surfaces SHIP offers (§8.3, §17), with the page each one is.</summary>
    public static class SurfaceNames
    {
        public const string AccountProfile = "account.profile";
        public const string AccountSecurity = "account.security";
        public const string AdminUser = "admin.user";
        public const string AdminGroup = "admin.group";

        /// <summary>All of them, in the order the manifest and the approval page list them.</summary>
        public static readonly IReadOnlyList<string> All = [AccountProfile, AccountSecurity, AdminUser, AdminGroup];

        /// <summary>Whether a host may show it only with the admin console allowed too.</summary>
        public static bool NeedsConsole(string surface) => surface is AdminUser or AdminGroup;
    }

    /// <summary>The <c>subject.kind</c> values (§17).</summary>
    public static class SubjectKinds
    {
        public const string User = "user";
        public const string Group = "group";
    }

    /// <summary>The <c>manage</c> link names (§11.5, since 1.4) and the placeholder a template takes.</summary>
    public static class ManageNames
    {
        public const string User = "user";
        public const string Group = "group";
        public const string NewUser = "users/new";
        public const string NewGroup = "groups/new";
        public const string ConnectApp = "apps/connect";
        public const string IdPlaceholder = "{id}";
    }

    /// <summary>Result kinds SHIP sends (§15).</summary>
    public static class ResultKinds
    {
        public const string Page = "page";
        public const string User = "user";
        public const string Group = "group";
        public const string Device = "device";
    }

    /// <summary>Badge reasons SHIP sends.</summary>
    public static class BadgeReasons
    {
        public const string PasswordExpiry = "password-expiry";
        public const string RecoveryMissing = "recovery-missing";
    }

    /// <summary>Badge tones (§8.2).</summary>
    public static class Tones
    {
        public const string Info = "info";
        public const string Warning = "warning";
        public const string Danger = "danger";
    }

    /// <summary>Section <c>requires</c> hints (§15).</summary>
    public static class Requires
    {
        public const string SignedIn = "signed-in";
        public const string Admin = "admin";
        public const string Helpdesk = "helpdesk";
    }

    /// <summary>Manifest link relations (§15).</summary>
    public static class LinkRelations
    {
        public const string Account = "account";
        public const string Password = "password";
        public const string SignIn = "signin";
    }

    /// <summary>Browser features SHIP asks a host to grant its frame (§15).</summary>
    public static class Permissions
    {
        public const string ClipboardWrite = "clipboard-write";
    }

    /// <summary>Extra iframe sandbox tokens an app may ask for in its manifest (§13.4): only these two exist.</summary>
    public static class Sandbox
    {
        public const string AllowDownloads = "allow-downloads";
        public const string AllowModals = "allow-modals";
    }

    /// <summary>The pairing address's parameters and answers (§10).</summary>
    public static class Pairing
    {
        public const string Marker = "dock";
        public const string MarkerValue = "1";
        public const string HostOrigin = "host_origin";
        public const string HostName = "host_name";
        public const string ReturnUri = "return_uri";
        public const string State = "state";
        public const string Capabilities = "capabilities";

        /// <summary>The surfaces asked for, and in the return the ones approved (since 1.1).</summary>
        public const string Surfaces = "surfaces";

        /// <summary>Since 1.2: the host's own gate serves the app. SHIP never allows that, so such a request is denied.</summary>
        public const string Gated = "gated";

        /// <summary>Since 1.3: in an allowed return, 1 when everything works inside the host, 0 when not.</summary>
        public const string FullApp = "fullApp";
        public const string Result = "result";
        public const string Allowed = "allowed";
        public const string Denied = "denied";
        public const string Error = "error";
    }

    /// <summary>Limits from §6 and §9.</summary>
    public static class Limits
    {
        public const int MaxPathLength = 2048;
        public const int MaxNameLength = 40;
        public const int MaxLabelLength = 40;
        public const int MaxTitleLength = 120;
        public const int MaxDetailLength = 80;
        public const int MaxBadgeLabelLength = 60;
        public const int MaxQueryLength = 100;
        public const int MaxSections = 8;
        public const int MaxResults = 20;
        public const int MaxCapabilities = 16;
        public const int MaxMessageLength = 16 * 1024;
        public const int MaxStatusIds = 100;
        public const int MaxSurfaces = 8;
    }
}
