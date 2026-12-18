using System.Collections.Concurrent;
using System.Globalization;
using MudBlazor;

namespace Ship.Portal.Components.Layout;

internal static class ShipTheme
{
    private static readonly string[] FontStack =
        ["\"Segoe UI Variable Text\"", "\"Segoe UI\"", "system-ui", "-apple-system", "Roboto", "\"Helvetica Neue\"", "Arial", "sans-serif"];

    private static readonly ConcurrentDictionary<string, MudTheme> Accented = new(StringComparer.OrdinalIgnoreCase);

    public static MudTheme Theme { get; } = Create(null);

    /// <summary>The theme with an admin's accent color (from Settings) as the primary color, or SHIP's own without one.</summary>
    public static MudTheme For(string? accentColor) =>
        accentColor is null ? Theme : Accented.GetOrAdd(accentColor, Create);

    private static MudTheme Create(string? accent) => new()
    {
        PaletteLight = new PaletteLight
        {
            Primary = accent ?? "#1d4ed8",
            Secondary = "#0d9488",
            Tertiary = "#7c3aed",
            AppbarBackground = "#0f172a",
            AppbarText = "#f8fafc",
            Background = "#f6f8fb",
            Surface = "#ffffff",
            DrawerBackground = "#ffffff",
            TextPrimary = "#0f172a",
            TextSecondary = "#475569",
            LinesDefault = "#e2e8f0",
        },
        PaletteDark = new PaletteDark
        {
            Primary = accent is null ? "#60a5fa" : Lighten(accent, 0.35),
            Secondary = "#2dd4bf",
            Tertiary = "#a78bfa",
            AppbarBackground = "#0b1220",
            AppbarText = "#e2e8f0",
            Background = "#0b1220",
            Surface = "#111a2e",
            DrawerBackground = "#0f172a",
            TextPrimary = "#e2e8f0",
            TextSecondary = "#94a3b8",
            LinesDefault = "#1e293b",
        },
        LayoutProperties = new LayoutProperties
        {
            DefaultBorderRadius = "12px",
            AppbarHeight = "64px",
        },
        Typography = new Typography
        {
            Default = new DefaultTypography { FontFamily = FontStack },
            H4 = new H4Typography { FontFamily = FontStack, FontWeight = "650", LetterSpacing = "-.02em" },
            H5 = new H5Typography { FontFamily = FontStack, FontWeight = "600", LetterSpacing = "-.01em" },
            H6 = new H6Typography { FontFamily = FontStack, FontWeight = "600" },
            Button = new ButtonTypography { FontFamily = FontStack, FontWeight = "600", TextTransform = "none" },
        },
    };

    /// <summary>Mixes a #rrggbb color with white, so an accent chosen for light mode stays readable on dark backgrounds.</summary>
    private static string Lighten(string color, double amount)
    {
        var rgb = Convert.ToInt32(color[1..], 16);
        int Mix(int channel) => (int)Math.Round(channel + ((255 - channel) * amount));
        return string.Create(CultureInfo.InvariantCulture, $"#{Mix((rgb >> 16) & 0xff):x2}{Mix((rgb >> 8) & 0xff):x2}{Mix(rgb & 0xff):x2}");
    }
}
