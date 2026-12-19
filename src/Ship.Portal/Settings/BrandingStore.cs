using System.Security.Cryptography;
using System.Text.Json;
using System.Text.RegularExpressions;
using Ship.Channel;
using Ship.Portal.Components.Layout;

namespace Ship.Portal.Settings;

/// <summary>How the portal looks: its name, tagline, logo and accent color. Not secret, and nothing here decides who may do what.</summary>
/// <param name="LogoFile">The uploaded logo's file name in the branding folder, or null for SHIP's own logo.</param>
/// <param name="Version">Changes with every save, so browsers fetch a new logo.</param>
internal sealed record PortalBranding(
    string SiteName = PortalBranding.DefaultSiteName,
    string Tagline = PortalBranding.DefaultTagline,
    string? AccentColor = null,
    string? LogoFile = null,
    long Version = 0)
{
    public const string DefaultSiteName = "SHIP";
    public const string DefaultTagline = "Self-Hosted Identity Portal";
    public const int MaxSiteNameLength = 40;
    public const int MaxTaglineLength = 80;
    public const int MaxLogoBytes = 256 * 1024;

    public string LogoUrl => LogoFile is null ? "ship-logo.svg" : $"{BrandingEndpoints.LogoPath}?v={Version}";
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
                _current = stored with { LogoFile = stored.LogoFile is { } logo && IsLogoName(logo) && File.Exists(Path.Combine(_logoFolder, logo)) ? logo : null };
            }
        }
        catch (JsonException)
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

    public void Save(string siteName, string? tagline, string? accentColor)
    {
        if (Check(siteName, tagline, accentColor) is { } problem)
        {
            throw new ArgumentException(problem, nameof(siteName));
        }

        Update(current => current with { SiteName = siteName.Trim(), Tagline = tagline?.Trim() ?? string.Empty, AccentColor = accentColor?.ToLowerInvariant() });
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
    private PortalBranding Update(Func<PortalBranding, PortalBranding> change)
    {
        PortalBranding previous;
        lock (_gate)
        {
            previous = _current;
            var updated = change(_current) with { Version = _current.Version + 1 };
            Directory.CreateDirectory(Path.GetDirectoryName(_path)!);
            var temp = _path + ".tmp";
            File.WriteAllBytes(temp, JsonSerializer.SerializeToUtf8Bytes(updated, ChannelProtocol.JsonOptions));
            File.Move(temp, _path, overwrite: true);
            _current = updated;
        }

        Changed?.Invoke();
        return previous;
    }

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

    [GeneratedRegex(@"\A#[0-9a-fA-F]{6}\z")]
    private static partial Regex Color();

    [GeneratedRegex(@"\Alogo-[0-9]{1,20}\.(png|jpg|webp)\z")]
    private static partial Regex LogoName();
}
