namespace Ship.Portal.Components.Layout;

/// <summary>The theme a page starts in: dark or light, and whether that was chosen or follows the device.</summary>
internal sealed record ThemeStart(bool Dark, bool Chosen);
