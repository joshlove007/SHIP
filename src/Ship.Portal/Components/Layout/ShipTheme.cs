using System.Collections.Concurrent;
using System.Globalization;
using MudBlazor;

namespace Ship.Portal.Components.Layout;

internal static class ShipTheme
{
    private static readonly string[] FontStack =
        ["\"Segoe UI Variable Text\"", "\"Segoe UI\"", "system-ui", "-apple-system", "Roboto", "\"Helvetica Neue\"", "Arial", "sans-serif"];

    // Large headings use the display cut of Segoe UI Variable where there is one.
    private static readonly string[] DisplayFontStack = ["\"Segoe UI Variable Display\"", .. FontStack];

    // Text on the brand colors: white on the light theme's darker colors, navy on the dark theme's lighter ones.
    private const string White = "#ffffff";
    private const string Navy = "#0f172a";

    private static readonly ConcurrentDictionary<string, MudTheme> Accented = new(StringComparer.OrdinalIgnoreCase);

    public static MudTheme Theme { get; } = Create(null);

    /// <summary>The theme with an admin's accent color (from Settings) as the primary color, or SHIP's own without one.</summary>
    public static MudTheme For(string? accentColor) =>
        accentColor is null ? Theme : Accented.GetOrAdd(accentColor, Create);

    private static MudTheme Create(string? accent)
    {
        var lightPrimary = accent ?? "#1d4ed8";
        var darkPrimary = accent is null ? "#60a5fa" : Lighten(accent, 0.35);
        var lightText = ReadableTextOn(lightPrimary);
        var darkText = ReadableTextOn(darkPrimary);
        return new MudTheme
        {
            // Status colors pass WCAG AA as text on the page and as white text on a filled button; the "darken" shades are
            // what MudBlazor (and SHIP's badges) use for text on a tinted background.
            PaletteLight = new PaletteLight
            {
                Primary = lightPrimary,
                PrimaryContrastText = lightText,
                // The primary gradient ends in teal: a shade the primary's text color is readable on too.
                Secondary = lightText == White ? "#0f766e" : "#0d9488",
                SecondaryContrastText = lightText,
                Tertiary = "#7c3aed",
                Success = "#15803d",
                SuccessDarken = "#166534",
                Warning = "#b45309",
                WarningDarken = "#92400e",
                Error = "#b91c1c",
                ErrorDarken = "#991b1b",
                Info = "#0369a1",
                InfoDarken = "#075985",
                AppbarBackground = "#0f172a",
                AppbarText = "#f8fafc",
                Background = "#f6f8fb",
                Surface = "#ffffff",
                DrawerBackground = "#ffffff",
                TextPrimary = "#0f172a",
                TextSecondary = "#475569",
                LinesDefault = "#e2e8f0",
                // Field outlines need 3:1 against the page to be seen as fields.
                LinesInputs = "#8391a7",
            },
            PaletteDark = new PaletteDark
            {
                Primary = darkPrimary,
                PrimaryContrastText = darkText,
                Secondary = darkText == Navy ? "#2dd4bf" : "#0f766e",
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
                Error = "#f87171",
                ErrorDarken = "#fca5a5",
                ErrorContrastText = Navy,
                Info = "#38bdf8",
                InfoDarken = "#7dd3fc",
                InfoContrastText = Navy,
                AppbarBackground = "#0f172a",
                AppbarText = "#e2e8f0",
                Background = "#0b1220",
                Surface = "#131d33",
                DrawerBackground = "#0f172a",
                TextPrimary = "#e2e8f0",
                TextSecondary = "#94a3b8",
                LinesDefault = "#263249",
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
                H4 = new H4Typography { FontFamily = DisplayFontStack, FontSize = "1.75rem", FontWeight = "650", LineHeight = "1.25", LetterSpacing = "-.015em" },
                H5 = new H5Typography { FontFamily = DisplayFontStack, FontSize = "1.25rem", FontWeight = "600", LineHeight = "1.35", LetterSpacing = "-.01em" },
                H6 = new H6Typography { FontFamily = FontStack, FontSize = "1.0625rem", FontWeight = "600", LineHeight = "1.4", LetterSpacing = "0" },
                Subtitle1 = new Subtitle1Typography { FontFamily = FontStack, FontSize = "1rem", LineHeight = "1.5" },
                Body1 = new Body1Typography { FontFamily = FontStack, FontSize = ".9375rem", LineHeight = "1.55" },
                Body2 = new Body2Typography { FontFamily = FontStack, FontSize = ".875rem", LineHeight = "1.5" },
                Caption = new CaptionTypography { FontFamily = FontStack, FontSize = ".75rem", LineHeight = "1.45" },
                Button = new ButtonTypography { FontFamily = FontStack, FontWeight = "600", TextTransform = "none" },
            },
        };
    }

    /// <summary>White or navy, whichever reads better on the color (an admin's accent can be light or dark).</summary>
    internal static string ReadableTextOn(string color) =>
        Contrast(color, White) >= Contrast(color, Navy) ? White : Navy;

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
    private static string Lighten(string color, double amount)
    {
        var rgb = Convert.ToInt32(color[1..], 16);
        int Mix(int channel) => (int)Math.Round(channel + ((255 - channel) * amount));
        return string.Create(CultureInfo.InvariantCulture, $"#{Mix((rgb >> 16) & 0xff):x2}{Mix((rgb >> 8) & 0xff):x2}{Mix(rgb & 0xff):x2}");
    }
}
