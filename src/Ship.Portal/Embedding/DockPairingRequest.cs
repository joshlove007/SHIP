using Ship.Core.AppTiles;
using Ship.Core.Dock;

namespace Ship.Portal.Embedding;

/// <summary>
/// A Dock host asking to be paired (§10): its origin and name, where to send the browser back, its state value and the
/// capabilities it asks for. Everything is checked before an admin sees it, and again when they answer.
/// </summary>
/// <param name="Origin">The host's canonical origin (<see cref="DockOrigin"/>).</param>
/// <param name="Name">Plain text, trimmed, at most 40 characters; empty when none was given.</param>
/// <param name="Return">The return address: on exactly <paramref name="Origin"/>, no user info, query or fragment.</param>
/// <param name="State">Echoed back unchanged.</param>
/// <param name="Capabilities">The capabilities asked for that SHIP knows, in the protocol's order (unknown ones are ignored).</param>
internal sealed record DockPairingRequest(string Origin, string Name, Uri Return, string State, IReadOnlyList<string> Capabilities)
{
    public const int MaxReturnLength = 2048;
    public const int MaxStateLength = 512;
    public const int MaxCapabilitiesLength = 512;
    public const int MaxPermissionsLength = 512;
    public const int MaxPermissions = 16;

    /// <summary>
    /// The browser features the host says it will let SHIP's frame use (its iframe <c>allow</c>), from the optional
    /// <c>permissions</c> parameter (Dock 1.1 §10): shown to the admin, never sent back. Only well-formed tokens are kept,
    /// known or not.
    /// </summary>
    public IReadOnlyList<string> Permissions { get; init; } = [];

    /// <summary>
    /// The surfaces the host has a place for and asks for (the optional <c>surfaces</c> parameter, Dock 1.1 §10): only the ones
    /// SHIP offers, in its own order, and only with the <c>surfaces</c> capability asked for.
    /// </summary>
    public IReadOnlyList<string> Surfaces { get; init; } = [];

    /// <summary>Whether the host asked for surfaces, so the return says which were approved (possibly none).</summary>
    public bool AsksForSurfaces => Capabilities.Contains(DockProtocol.Capabilities.Surfaces);

    /// <summary>The surfaces a <c>surfaces</c> parameter names that SHIP offers; empty when there's none or it's too long.</summary>
    public static IReadOnlyList<string> ReadSurfaces(string? surfaces)
    {
        if (surfaces is null || surfaces.Length > MaxCapabilitiesLength)
        {
            return [];
        }

        var asked = surfaces.Split(' ', StringSplitOptions.RemoveEmptyEntries);
        return [.. DockProtocol.SurfaceNames.All.Where(asked.Contains)];
    }

    /// <summary>This request with the surfaces it asks for, which count only when it asks for the <c>surfaces</c> capability.</summary>
    public DockPairingRequest WithSurfaces(string? surfaces) => this with { Surfaces = AsksForSurfaces ? ReadSurfaces(surfaces) : [] };

    /// <summary>The tokens of a <c>permissions</c> parameter: lowercase letters, digits and hyphens, at most 64 each; empty when there's none or it's too long.</summary>
    public static IReadOnlyList<string> ReadPermissions(string? permissions) =>
        permissions is null || permissions.Length > MaxPermissionsLength
            ? []
            : [.. permissions.Split(' ', StringSplitOptions.RemoveEmptyEntries)
                .Where(token => token.Length <= 64 && token[0] is >= 'a' and <= 'z' && token.All(c => c is (>= 'a' and <= 'z') or (>= '0' and <= '9') or '-'))
                .Distinct(StringComparer.Ordinal)
                .Take(MaxPermissions)];

    /// <summary>The request, or null with what's wrong in <paramref name="problem"/>.</summary>
    public static DockPairingRequest? Read(
        string? marker, string? origin, string? name, string? returnUri, string? state, string? capabilities, out string? problem)
    {
        problem = null;
        if (marker != DockProtocol.Pairing.MarkerValue)
        {
            problem = "It isn't a Dock pairing request.";
            return null;
        }

        if (DockOrigin.Parse(origin) is not { } canonical)
        {
            problem = "The portal's address isn't one SHIP can be shown in. It must be https, or plain http to a private IP address, with nothing after the host name.";
            return null;
        }

        var label = Clean(name);
        if (label is null)
        {
            problem = $"The portal's name must be plain text, at most {DockProtocol.Limits.MaxNameLength} characters.";
            return null;
        }

        // Same origin as the host; no user info, query or fragment; https unless the host itself is on http.
        if (returnUri is null || returnUri.IndexOfAny(['?', '#']) >= 0 || AppTileUrl.Parse(returnUri, MaxReturnLength) is not { } back ||
            DockOrigin.Of(back) != canonical || back.AbsoluteUri.Length > MaxReturnLength)
        {
            problem = "The address to go back to isn't on the portal's own address, or it has a query or fragment.";
            return null;
        }

        if (state is not { Length: > 0 and <= MaxStateLength } || state.Any(c => c is < '!' or > '~'))
        {
            problem = "The request is missing its state value, or it isn't plain text.";
            return null;
        }

        if (capabilities is { Length: > MaxCapabilitiesLength })
        {
            problem = "The request asks for too much.";
            return null;
        }

        var asked = (capabilities ?? string.Empty).Split(' ', StringSplitOptions.RemoveEmptyEntries);
        return new DockPairingRequest(canonical, label, back, state, [.. DockProtocol.Capabilities.All.Where(asked.Contains)]);
    }

    /// <summary>
    /// The return address with the state, the result and (when allowed) the approved capabilities, the approved surfaces
    /// when the host asked for surfaces (possibly none), and whether everything works inside it (Dock 1.3, <c>fullApp</c>).
    /// </summary>
    public string ReturnWith(string result, IReadOnlyList<string>? approved = null, IReadOnlyList<string>? surfaces = null, bool fullApp = false) =>
        $"{Return.AbsoluteUri}?{DockProtocol.Pairing.State}={Uri.EscapeDataString(State)}&{DockProtocol.Pairing.Result}={result}" +
        (approved is null ? string.Empty : $"&{DockProtocol.Pairing.Capabilities}={Uri.EscapeDataString(string.Join(' ', approved))}") +
        (approved is null || !AsksForSurfaces ? string.Empty : $"&{DockProtocol.Pairing.Surfaces}={Uri.EscapeDataString(string.Join(' ', surfaces ?? []))}") +
        (approved is null ? string.Empty : $"&{DockProtocol.Pairing.FullApp}={(fullApp ? '1' : '0')}");

    /// <summary>The pairing page's own address for this request (after signing in, SHIP comes back to it).</summary>
    public string PagePath =>
        $"{DockRoutes.PairingPath}?{DockProtocol.Pairing.Marker}={DockProtocol.Pairing.MarkerValue}" +
        $"&{DockProtocol.Pairing.HostOrigin}={Uri.EscapeDataString(Origin)}" +
        (Name.Length > 0 ? $"&{DockProtocol.Pairing.HostName}={Uri.EscapeDataString(Name)}" : string.Empty) +
        $"&{DockProtocol.Pairing.ReturnUri}={Uri.EscapeDataString(Return.AbsoluteUri)}&{DockProtocol.Pairing.State}={Uri.EscapeDataString(State)}" +
        $"&{DockProtocol.Pairing.Capabilities}={Uri.EscapeDataString(string.Join(' ', Capabilities))}" +
        (Surfaces.Count > 0 ? $"&{DockProtocol.Pairing.Surfaces}={Uri.EscapeDataString(string.Join(' ', Surfaces))}" : string.Empty) +
        (Permissions.Count > 0 ? $"&{DockRoutes.PermissionsParameter}={Uri.EscapeDataString(string.Join(' ', Permissions))}" : string.Empty);

    /// <summary>The name to show: the one given, else the host name.</summary>
    public string DisplayName => Name.Length > 0 ? Name : new Uri(Origin).Host;

    public override string ToString() => $"{nameof(DockPairingRequest)} {{ Origin = {Origin} }}";

    /// <summary>
    /// Text as §6 asks: tab, LF and CR become a space; other controls, bidi overrides and zero-width characters are removed
    /// (before whitespace is mapped, since .NET counts VT, FF and NEL as whitespace); whitespace collapsed; null when too long.
    /// </summary>
    internal static string? Clean(string? text)
    {
        var kept = new string([.. (text ?? string.Empty).Where(c => !IsHidden(c)).Select(c => char.IsWhiteSpace(c) ? ' ' : c)]);
        var collapsed = string.Join(' ', kept.Split(' ', StringSplitOptions.RemoveEmptyEntries));
        return collapsed.Length <= DockProtocol.Limits.MaxNameLength ? collapsed : null;
    }

    private static bool IsHidden(char c) =>
        (char.IsControl(c) && c is not ('\t' or '\n' or '\r')) ||
        c is >= '\u202A' and <= '\u202E' or >= '\u2066' and <= '\u2069' or >= '\u200B' and <= '\u200F' or '\uFEFF';
}
