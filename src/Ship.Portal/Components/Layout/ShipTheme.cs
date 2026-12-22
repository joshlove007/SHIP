using System.Collections.Concurrent;
using System.Globalization;
using MudBlazor;

namespace Ship.Portal.Components.Layout;

internal static class ShipTheme
{
    // Inter is self-hosted (wwwroot/fonts, see app.css); the rest is the fallback stack from docs/branding/tokens.md.
    // MudBlazor quotes the names with spaces itself.
    private static readonly string[] FontStack =
        ["Inter", "Segoe UI Variable Text", "Segoe UI", "system-ui", "-apple-system", "Roboto", "Helvetica Neue", "Arial", "sans-serif"];

    // Text on the brand colors: white on the light theme's darker colors, navy on the dark theme's lighter ones, and black
    // on mid-tones where neither reaches 4.5:1.
    private const string White = "#ffffff";
    private const string Navy = "#0f172a";
    private const string Black = "#000000";

    /// <summary>The light page background, the lightest thing an accent focus ring or link sits on in light mode.</summary>
    internal const string LightBackground = "#f6f8fb";

    /// <summary>The dark page background (also the installed app's splash screen in dark mode).</summary>
    internal const string DarkBackground = "#0b1220";

    /// <summary>The dark theme's cards, the lightest thing an accent sits on in dark mode.</summary>
    internal const string DarkSurface = "#111a2e";

    /// <summary>What an accent needs against the page to show as a focus ring, a link or a highlight (WCAG non-text contrast).</summary>
    internal const double MinimumAccentContrast = 3;

    private const double MinimumTextContrast = 4.5;

    /// <summary>
    /// With an admin's accent, filled main buttons run from the accent to its gradient end with the text color picked for
    /// them (see <see cref="GradientEnd"/>) instead of the default action gradient in app.css.
    /// </summary>
    internal const string AccentActionCss =
        ":root { --ship-action-start: var(--mud-palette-primary); --ship-action-end: var(--mud-palette-secondary); " +
        "--ship-action-text: var(--mud-palette-primary-text); --ship-action-hover: brightness(1.08); }";

    private static readonly ConcurrentDictionary<string, MudTheme> Accented = new(StringComparer.OrdinalIgnoreCase);

    public static MudTheme Theme { get; } = Create(null);

    /// <summary>The theme with an admin's accent color (from Settings) as the primary color, or SHIP's own without one.</summary>
    public static MudTheme For(string? accentColor) =>
        accentColor is null ? Theme : Accented.GetOrAdd(accentColor, Create);

    /// <summary>The page marker a home portal's light or dark choice sets on a framed page (see frame.js).</summary>
    public const string HostThemeAttribute = "data-ship-host-theme";

    private static readonly ConcurrentDictionary<(string? Accent, bool Dark), MudTheme> HostThemes = new();

    /// <summary>
    /// The same theme with its CSS variables scoped to <c>html[data-ship-host-theme="light"]</c> or <c>"dark"</c>, so a framed
    /// page can switch to the home portal's choice in the browser alone (on plain-HTML pages too) without a cookie.
    /// </summary>
    public static MudTheme ForHost(string? accentColor, bool dark) => HostThemes.GetOrAdd((accentColor, dark), key =>
    {
        var theme = Create(key.Accent);
        // MudBlazor writes the scope after a colon (":root" by default), so it goes inside :is(), which keeps its specificity.
        theme.PseudoCss = new PseudoCss { Scope = $"is(html[{HostThemeAttribute}=\"{(key.Dark ? "dark" : "light")}\"])" };
        return theme;
    });

    private static MudTheme Create(string? accent)
    {
        // An accent too light (or, in dark mode, too dark) to see against the page is shaded until it is; Settings refuses
        // such colors, so this only matters for one saved before it did.
        var lightPrimary = accent is null ? "#1d4ed8" : Shade(accent, Darken, LightBackground);
        var darkPrimary = accent is null ? "#60a5fa" : Shade(Lighten(accent, 0.35), Lighten, DarkSurface);
        var lightText = ReadableTextOn(lightPrimary);
        var darkText = ReadableTextOn(darkPrimary);
        return new MudTheme
        {
            // The colors are the shared design tokens (docs/branding/tokens.md). Status colors pass WCAG AA as text on the
            // page and as white text on a filled button; the "darken" shades are what MudBlazor (and SHIP's badges) use
            // for text on a tinted background.
            PaletteLight = new PaletteLight
            {
                Primary = lightPrimary,
                PrimaryContrastText = lightText,
                // The primary gradient ends in teal: a shade the primary's text color is readable on too.
                Secondary = GradientEnd(lightPrimary, lightText, lightText == White ? "#0f766e" : "#0d9488"),
                SecondaryContrastText = lightText,
                Tertiary = "#7c3aed",
                Success = "#15803d",
                SuccessDarken = "#166534",
                SuccessContrastText = White,
                Warning = "#b45309",
                WarningDarken = "#92400e",
                WarningContrastText = White,
                Error = "#b91c1c",
                ErrorDarken = "#991b1b",
                ErrorContrastText = White,
                Info = "#1d4ed8",
                InfoDarken = "#1e40af",
                InfoContrastText = White,
                AppbarBackground = "#0f172a",
                AppbarText = "#f8fafc",
                Background = LightBackground,
                Surface = "#ffffff",
                DrawerBackground = "#ffffff",
                TextPrimary = "#0f172a",
                TextSecondary = "#475569",
                LinesDefault = "#e2e8f0",
                // Field outlines need 3:1 against the page to be seen as fields.
                LinesInputs = "#7b8794",
            },
            PaletteDark = new PaletteDark
            {
                Primary = darkPrimary,
                PrimaryContrastText = darkText,
                Secondary = GradientEnd(darkPrimary, darkText, darkText == White ? "#0f766e" : "#2dd4bf"),
                SecondaryContrastText = darkText,
                Tertiary = "#a78bfa",
                TertiaryContrastText = Navy,
                // On a dark page the "darken" shades are lighter, so text on a tinted background stays readable.
                Success = "#4ade80",
                SuccessDarken = "#86efac",
                SuccessContrastText = Navy,
                Warning = "#fbbf24",
                WarningDarken = "#fcd34d",
                WarningContrastText = Navy,
                Error = "#fca5a5",
                ErrorDarken = "#fecaca",
                ErrorContrastText = Navy,
                Info = "#93c5fd",
                InfoDarken = "#bfdbfe",
                InfoContrastText = Navy,
                AppbarBackground = "#0f172a",
                AppbarText = "#e2e8f0",
                Background = DarkBackground,
                Surface = DarkSurface,
                DrawerBackground = DarkSurface,
                TextPrimary = "#e2e8f0",
                TextSecondary = "#94a3b8",
                LinesDefault = "#1e293b",
                LinesInputs = "#64748b",
            },
            LayoutProperties = new LayoutProperties
            {
                DefaultBorderRadius = "12px",
                AppbarHeight = "64px",
            },
            Typography = new Typography
            {
                Default = new DefaultTypography { FontFamily = FontStack },
                // Page titles, section titles and card titles.
                H4 = new H4Typography { FontFamily = FontStack, FontSize = "1.5rem", FontWeight = "650", LineHeight = "1.25", LetterSpacing = "-.01em" },
                H5 = new H5Typography { FontFamily = FontStack, FontSize = "1.25rem", FontWeight = "600", LineHeight = "1.35", LetterSpacing = "-.01em" },
                H6 = new H6Typography { FontFamily = FontStack, FontSize = "1.125rem", FontWeight = "600", LineHeight = "1.4", LetterSpacing = "0" },
                Subtitle1 = new Subtitle1Typography { FontFamily = FontStack, FontSize = "1rem", LineHeight = "1.5" },
                Body1 = new Body1Typography { FontFamily = FontStack, FontSize = "1rem", LineHeight = "1.5" },
                Body2 = new Body2Typography { FontFamily = FontStack, FontSize = ".875rem", LineHeight = "1.5" },
                Caption = new CaptionTypography { FontFamily = FontStack, FontSize = ".75rem", LineHeight = "1.45" },
                Button = new ButtonTypography { FontFamily = FontStack, FontWeight = "600", TextTransform = "none" },
            },
        };
    }

    /// <summary>
    /// White or navy, whichever reads better on the color (an admin's accent can be light or dark), or black for a mid-tone
    /// on which neither reaches 4.5:1.
    /// </summary>
    internal static string ReadableTextOn(string color)
    {
        var text = Contrast(color, White) >= Contrast(color, Navy) ? White : Navy;
        return Contrast(color, text) < MinimumTextContrast && Contrast(color, Black) > Contrast(color, text) ? Black : text;
    }

    // With an accent, primary buttons run from the primary to the secondary (AccentActionCss). The teal end is used when the
    // text reads on every color along the way; otherwise the button is plain primary, which the text was chosen for.
    private static string GradientEnd(string primary, string text, string teal)
    {
        for (var step = 0; step <= 20; step++)
        {
            if (Contrast(Blend(primary, teal, step / 20.0), text) < MinimumTextContrast)
            {
                return primary;
            }
        }

        return teal;
    }

    /// <summary>Whether an accent shows against the light page: focus rings, links and highlights are drawn in it.</summary>
    internal static bool IsVisibleAccent(string color) => Contrast(color, LightBackground) >= MinimumAccentContrast;

    // Mixes the color further towards black or white, a step at a time, until it reaches 3:1 against the background.
    private static string Shade(string color, Func<string, double, string> mix, string background)
    {
        var shaded = color;
        for (var step = 1; step <= 20 && Contrast(shaded, background) < MinimumAccentContrast; step++)
        {
            shaded = mix(color, step * 0.05);
        }

        return shaded;
    }

    /// <summary>The WCAG contrast ratio between two #rrggbb colors.</summary>
    internal static double Contrast(string first, string second)
    {
        var (a, b) = (Luminance(first), Luminance(second));
        return (Math.Max(a, b) + 0.05) / (Math.Min(a, b) + 0.05);
    }

    private static double Luminance(string color)
    {
        var rgb = Convert.ToInt32(color[1..], 16);
        static double Channel(int value)
        {
            var c = value / 255.0;
            return c <= 0.03928 ? c / 12.92 : Math.Pow((c + 0.055) / 1.055, 2.4);
        }

        return (0.2126 * Channel((rgb >> 16) & 0xff)) + (0.7152 * Channel((rgb >> 8) & 0xff)) + (0.0722 * Channel(rgb & 0xff));
    }

    /// <summary>Mixes a #rrggbb color with white, so an accent chosen for light mode stays readable on dark backgrounds.</summary>
    private static string Lighten(string color, double amount) => Blend(color, White, amount);

    private static string Darken(string color, double amount) => Blend(color, Black, amount);

    /// <summary>The #rrggbb color part of the way from one color to another, the way a CSS gradient mixes them.</summary>
    private static string Blend(string from, string to, double amount)
    {
        var (a, b) = (Convert.ToInt32(from[1..], 16), Convert.ToInt32(to[1..], 16));
        int Channel(int shift)
        {
            var start = (a >> shift) & 0xff;
            return (int)Math.Round(start + ((((b >> shift) & 0xff) - start) * amount));
        }

        return string.Create(CultureInfo.InvariantCulture, $"#{Channel(16):x2}{Channel(8):x2}{Channel(0):x2}");
    }
}
