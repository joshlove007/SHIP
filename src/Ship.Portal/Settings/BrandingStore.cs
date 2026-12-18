using System.Text.Json;
using System.Text.RegularExpressions;
using Ship.Channel;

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
    private PortalBranding _current = new();

    public BrandingStore(string dataPath)
    {
        _path = Path.Combine(dataPath, "branding.json");
        _logoFolder = Path.Combine(dataPath, "branding");
        try
        {
            if (File.Exists(_path) && JsonSerializer.Deserialize<PortalBranding>(File.ReadAllBytes(_path), ChannelProtocol.JsonOptions) is { } stored &&
                Check(stored.SiteName, stored.Tagline, stored.AccentColor) is null)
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
        var name = $"logo-{DateTimeOffset.UtcNow.ToUnixTimeMilliseconds()}{extension}";
        File.WriteAllBytes(Path.Combine(_logoFolder, name), image);
        var previous = Current.LogoFile;
        Update(current => current with { LogoFile = name });
        DeleteLogo(previous);
        return null;
    }

    public void RemoveLogo()
    {
        var previous = Current.LogoFile;
        Update(current => current with { LogoFile = null });
        DeleteLogo(previous);
    }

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

    private void Update(Func<PortalBranding, PortalBranding> change)
    {
        lock (_gate)
        {
            var updated = change(_current) with { Version = _current.Version + 1 };
            Directory.CreateDirectory(Path.GetDirectoryName(_path)!);
            var temp = _path + ".tmp";
            File.WriteAllBytes(temp, JsonSerializer.SerializeToUtf8Bytes(updated, ChannelProtocol.JsonOptions));
            File.Move(temp, _path, overwrite: true);
            _current = updated;
        }

        Changed?.Invoke();
    }

    private void DeleteLogo(string? name)
    {
        if (name is not null && IsLogoName(name))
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
