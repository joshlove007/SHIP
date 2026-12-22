using System.Security.Cryptography;
using System.Text.Json;
using System.Text.RegularExpressions;
using Ship.Channel;
using Ship.Core.AppTiles;
using Ship.Portal.Components.Layout;

namespace Ship.Portal.Settings;

/// <summary>
/// How the portal looks: its name, tagline, logo, accent color and an optional link back to a home portal. Not secret, and
/// nothing here decides who may do what.
/// </summary>
/// <param name="LogoFile">The uploaded logo's file name in the branding folder, or null for SHIP's own logo.</param>
/// <param name="Version">Changes with every save, so browsers fetch a new logo.</param>
/// <param name="HomePortalUrl">
/// Where "Back to …" links go: the home page or dashboard people came from. Null (the default) shows no link anywhere.
/// </param>
/// <param name="HomePortalName">What those links call it; null means <see cref="DefaultHomePortalName"/>.</param>
internal sealed record PortalBranding(
    string SiteName = PortalBranding.DefaultSiteName,
    string Tagline = PortalBranding.DefaultTagline,
    string? AccentColor = null,
    string? LogoFile = null,
    long Version = 0,
    string? HomePortalUrl = null,
    string? HomePortalName = null)
{
    public const string DefaultSiteName = "SHIP";
    public const string DefaultTagline = "Self-Hosted Identity Portal";
    public const string DefaultHomePortalName = "Home";
    public const int MaxSiteNameLength = 40;
    public const int MaxTaglineLength = 80;
    public const int MaxHomePortalUrlLength = 2048;
    public const int MaxHomePortalNameLength = 40;
    public const int MaxLogoBytes = 256 * 1024;

    public string LogoUrl => LogoFile is null ? "ship-logo.svg" : $"{BrandingEndpoints.LogoPath}?v={Version}";

    /// <summary>The link back to the home portal, checked again here, or null when there's none (or it isn't one SHIP shows).</summary>
    public HomePortalLink? HomePortal =>
        BrandingStore.HomePortalProblem(HomePortalUrl, HomePortalName) is null && BrandingStore.HomePortalUri(HomePortalUrl) is { } uri
            ? new HomePortalLink(uri.AbsoluteUri, string.IsNullOrWhiteSpace(HomePortalName) ? DefaultHomePortalName : HomePortalName.Trim())
            : null;
}

/// <summary>
/// A plain link back to the home portal: same tab, no referrer, and SHIP never calls it. When the home portal shows SHIP in
/// a frame, the link leaves the frame (<see cref="Target"/>) rather than opening the portal inside itself.
/// </summary>
public sealed record HomePortalLink(string Url, string Name)
{
    public const string Rel = "noopener noreferrer";
    public const string Target = "_top";

    public string BackText => $"Back to {Name}";
}

/// <summary>
/// Keeps <see cref="PortalBranding"/> in <c>branding.json</c> and the logo in a <c>branding</c> folder, both in the portal's
/// config folder. Only admins change it, through the Settings page, which asks the broker first.
/// </summary>
internal sealed partial class BrandingStore
{
    private readonly string _path;
    private readonly string _logoFolder;
    private readonly Lock _gate = new();
    private readonly Func<string> _newLogoId;
    private PortalBranding _current = new();

    /// <param name="newLogoId">Makes the digits of a new logo's file name; tests pass their own.</param>
    public BrandingStore(string dataPath, Func<string>? newLogoId = null)
    {
        // Random, so two uploads at the same moment never get the same name (and one never deletes the other's file).
        _newLogoId = newLogoId ?? (() => RandomNumberGenerator.GetString("0123456789", 20));
        _path = Path.Combine(dataPath, "branding.json");
        _logoFolder = Path.Combine(dataPath, "branding");
        try
        {
            if (File.Exists(_path) && JsonSerializer.Deserialize<PortalBranding>(File.ReadAllBytes(_path), ChannelProtocol.JsonOptions) is { } stored &&
                CheckShape(stored.SiteName, stored.Tagline, stored.AccentColor) is null)
            {
                var homeOk = HomePortalProblem(stored.HomePortalUrl, stored.HomePortalName) is null;
                _current = stored with
                {
                    LogoFile = stored.LogoFile is { } logo && IsLogoName(logo) && File.Exists(Path.Combine(_logoFolder, logo)) ? logo : null,
                    // A hand-edited link SHIP wouldn't save is dropped, not shown; the rest of the look stays.
                    HomePortalUrl = homeOk ? stored.HomePortalUrl : null,
                    HomePortalName = homeOk ? stored.HomePortalName : null,
                };
            }
        }
        catch (Exception e) when (e is JsonException or UriFormatException)
        {
            // A hand-edited file that can't be read: SHIP's own look until an admin saves again.
        }
    }

    public event Action? Changed;

    public PortalBranding Current
    {
        get
        {
            lock (_gate)
            {
                return _current;
            }
        }
    }

    /// <summary>What's wrong with these values, or null when they can be saved.</summary>
    public static string? Check(string? siteName, string? tagline, string? accentColor) =>
        CheckShape(siteName, tagline, accentColor)
        // Focus rings, links and highlights are drawn in the accent, so one that barely shows on the page hides them.
        ?? (accentColor is not null && !ShipTheme.IsVisibleAccent(accentColor) ? "That color is too light to see on the page. Choose a darker one." : null);

    // A saved accent from before Settings refused light ones still loads: the theme shades it until it shows.
    private static string? CheckShape(string? siteName, string? tagline, string? accentColor) =>
        string.IsNullOrWhiteSpace(siteName) ? "Enter a site name."
        : siteName.Trim().Length > PortalBranding.MaxSiteNameLength ? $"Keep the site name to {PortalBranding.MaxSiteNameLength} characters."
        : (tagline?.Trim().Length ?? 0) > PortalBranding.MaxTaglineLength ? $"Keep the tagline to {PortalBranding.MaxTaglineLength} characters."
        : $"{siteName}{tagline}".Any(char.IsControl) ? "Use plain text, on one line."
        : accentColor is not null && !Color().IsMatch(accentColor) ? "Choose a color like #1d4ed8."
        : null;

    /// <summary>
    /// What's wrong with a home portal link, or null when it can be saved (both empty included). It's an https address, or
    /// plain http only to a private IP address (RFC 1918 or an IPv6 unique local address), never the device itself, with no
    /// username or password in it; the name is plain text.
    /// </summary>
    public static string? HomePortalProblem(string? url, string? name)
    {
        if (name is not null && name.Any(char.IsControl))
        {
            return "Use plain text for the home portal's name, on one line.";
        }

        if (name?.Trim().Length > PortalBranding.MaxHomePortalNameLength)
        {
            return $"Keep the home portal's name to {PortalBranding.MaxHomePortalNameLength} characters.";
        }

        if (string.IsNullOrWhiteSpace(url))
        {
            return string.IsNullOrWhiteSpace(name) ? null : "Enter the home portal's address too, or clear its name.";
        }

        if (url.Trim().Length > PortalBranding.MaxHomePortalUrlLength)
        {
            return $"Keep the home portal's address to {PortalBranding.MaxHomePortalUrlLength} characters.";
        }

        if (HomePortalUri(url) is not { } uri)
        {
            return "Enter the home portal's full address, for example https://home.example.com.";
        }

        // What's saved and shown is the escaped form, which can be much longer than what was typed.
        if (uri.AbsoluteUri.Length > PortalBranding.MaxHomePortalUrlLength)
        {
            return $"Keep the home portal's address to {PortalBranding.MaxHomePortalUrlLength} characters.";
        }

        if (AppTileUrl.IsLoopback(uri))
        {
            return "This address points at the device the link is opened on. Use the home portal's own address.";
        }

        if (HasScriptInFragment(uri))
        {
            return "Remove the part after # from the address.";
        }

        return uri.Scheme == Uri.UriSchemeHttps || AppTileUrl.IsPrivateIPLiteral(uri)
            ? null
            : "Use an https address. Plain http is only allowed to a private IP address on your network, for example http://192.168.1.10.";
    }

    /// <summary>The home portal's address as a URI when it has the shape of one (an absolute http or https address); otherwise null.</summary>
    internal static Uri? HomePortalUri(string? url) => AppTileUrl.Parse(url, PortalBranding.MaxHomePortalUrlLength);

    // A fragment only matters to the page it opens, but one that carries a script address (javascript:, vbscript:) or
    // markup has no business in a link. Routes such as #/subscriptions are fine.
    private static bool HasScriptInFragment(Uri uri)
    {
        var fragment = new string([.. Uri.UnescapeDataString(uri.Fragment).Where(c => !char.IsWhiteSpace(c) && !char.IsControl(c))]);
        return fragment.Contains("script:", StringComparison.OrdinalIgnoreCase) || fragment.IndexOfAny(['<', '>', '"', '\'', '`']) >= 0;
    }

    /// <summary>Saves the name, tagline and accent color and keeps the home portal link as it is.</summary>
    public void Save(string siteName, string? tagline, string? accentColor)
    {
        if (Check(siteName, tagline, accentColor) is { } problem)
        {
            throw new ArgumentException(problem, nameof(siteName));
        }

        Update(current => current with { SiteName = siteName.Trim(), Tagline = tagline?.Trim() ?? string.Empty, AccentColor = accentColor?.ToLowerInvariant() });
    }

    /// <summary>Saves everything the General settings page edits, in one step.</summary>
    /// <returns>The branding just before and just after this save, read in the same step (for the audit line).</returns>
    public (PortalBranding Before, PortalBranding After) Save(string siteName, string? tagline, string? accentColor, string? homePortalUrl, string? homePortalName)
    {
        if ((Check(siteName, tagline, accentColor) ?? HomePortalProblem(homePortalUrl, homePortalName)) is { } problem)
        {
            throw new ArgumentException(problem, nameof(siteName));
        }

        var home = HomePortalUri(homePortalUrl)?.AbsoluteUri;
        return UpdateBoth(current => current with
        {
            SiteName = siteName.Trim(),
            Tagline = tagline?.Trim() ?? string.Empty,
            AccentColor = accentColor?.ToLowerInvariant(),
            HomePortalUrl = home,
            HomePortalName = home is null || string.IsNullOrWhiteSpace(homePortalName) ? null : homePortalName.Trim(),
        });
    }

    /// <summary>Sets only the home portal link (a home portal an admin just connected), keeping the rest of the look.</summary>
    /// <returns>The branding just before and just after this save.</returns>
    public (PortalBranding Before, PortalBranding After) SaveHomePortal(string homePortalUrl, string? homePortalName)
    {
        if (HomePortalProblem(homePortalUrl, homePortalName) is { } problem)
        {
            throw new ArgumentException(problem, nameof(homePortalUrl));
        }

        if (HomePortalUri(homePortalUrl) is not { } home)
        {
            throw new ArgumentException("Enter the home portal's full address.", nameof(homePortalUrl));
        }

        return UpdateBoth(current => current with
        {
            HomePortalUrl = home.AbsoluteUri,
            HomePortalName = string.IsNullOrWhiteSpace(homePortalName) ? null : homePortalName.Trim(),
        });
    }

    /// <summary>Stores a PNG, JPEG or WebP logo; returns why not when it isn't one.</summary>
    public string? SaveLogo(byte[] image)
    {
        ArgumentNullException.ThrowIfNull(image);
        if (image.Length > PortalBranding.MaxLogoBytes)
        {
            return $"The logo is too large. It can be at most {PortalBranding.MaxLogoBytes / 1024} KB.";
        }

        if (ImageExtension(image) is not { } extension)
        {
            return "Choose a PNG, JPEG or WebP image.";
        }

        Directory.CreateDirectory(_logoFolder);
        var name = $"logo-{_newLogoId()}{extension}";
        File.WriteAllBytes(Path.Combine(_logoFolder, name), image);
        DeleteLogo(Update(current => current with { LogoFile = name }).LogoFile);
        return null;
    }

    public void RemoveLogo() => DeleteLogo(Update(current => current with { LogoFile = null }).LogoFile);

    /// <summary>The uploaded logo and its content type, or null when SHIP's own logo is used.</summary>
    public (byte[] Bytes, string ContentType)? ReadLogo()
    {
        if (Current.LogoFile is not { } name || !File.Exists(Path.Combine(_logoFolder, name)))
        {
            return null;
        }

        var bytes = File.ReadAllBytes(Path.Combine(_logoFolder, name));
        return (bytes, Path.GetExtension(name) switch
        {
            ".png" => "image/png",
            ".webp" => "image/webp",
            _ => "image/jpeg",
        });
    }

    /// <returns>The branding as it was before, read in the same step as the change.</returns>
    private PortalBranding Update(Func<PortalBranding, PortalBranding> change) => UpdateBoth(change).Before;

    private (PortalBranding Before, PortalBranding After) UpdateBoth(Func<PortalBranding, PortalBranding> change)
    {
        PortalBranding previous;
        PortalBranding updated;
        lock (_gate)
        {
            previous = _current;
            updated = change(_current) with { Version = _current.Version + 1 };
            Directory.CreateDirectory(Path.GetDirectoryName(_path)!);
            var temp = _path + ".tmp";
            File.WriteAllBytes(temp, JsonSerializer.SerializeToUtf8Bytes(updated, ChannelProtocol.JsonOptions));
            File.Move(temp, _path, overwrite: true);
            _current = updated;
        }

        Changed?.Invoke();
        return (previous, updated);
    }

    /// <summary>
    /// Where a home portal link goes, for the log: its origin only, since a dashboard's path, query or fragment can hold a
    /// share token.
    /// </summary>
    public static string HomePortalOrigin(string? url) =>
        HomePortalUri(url) is { } uri ? uri.GetLeftPart(UriPartial.Authority) : "none";

    // Never the logo in use: an old name can equal the current one (an upload that reused it), and deleting it then would
    // leave the site without its logo.
    private void DeleteLogo(string? name)
    {
        if (name is not null && IsLogoName(name) && !string.Equals(name, Current.LogoFile, StringComparison.Ordinal))
        {
            File.Delete(Path.Combine(_logoFolder, name));
        }
    }

    // SVG is left out on purpose: it can carry script, and the logo is served from SHIP's own origin.
    private static string? ImageExtension(ReadOnlySpan<byte> image) =>
        image.StartsWith((ReadOnlySpan<byte>)[0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A]) ? ".png"
        : image.StartsWith((ReadOnlySpan<byte>)[0xFF, 0xD8, 0xFF]) ? ".jpg"
        : image.Length > 12 && image[..4].SequenceEqual("RIFF"u8) && image[8..12].SequenceEqual("WEBP"u8) ? ".webp"
        : null;

    private static bool IsLogoName(string name) => LogoName().IsMatch(name);

    /// <summary>The General settings page's audit line: who changed the look, what changed, and the home portal link's origin now.</summary>
    [LoggerMessage(EventId = 8020, Level = LogLevel.Information, Message = "{Admin} changed the site's look in Settings: {Fields}. Home portal link: {HomePortal}.")]
    public static partial void LogLookChanged(ILogger logger, string admin, string fields, string homePortal);

    [GeneratedRegex(@"\A#[0-9a-fA-F]{6}\z")]
    private static partial Regex Color();

    [GeneratedRegex(@"\Alogo-[0-9]{1,20}\.(png|jpg|webp)\z")]
    private static partial Regex LogoName();
}
