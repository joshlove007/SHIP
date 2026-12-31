namespace Ship.Portal.Components.Admin;

/// <summary>A name or line under a tile's figure, with where it leads (null for plain text).</summary>
public sealed record OverviewLine(string Text, string? Href = null);

/// <summary>
/// What a tile on the console's Overview found: a figure and what it means, or why it couldn't be read.
/// </summary>
/// <param name="AsOf">When a remembered answer was read; null for one read just now.</param>
public sealed record OverviewValue(string Figure, string Note, IReadOnlyList<OverviewLine>? Lines = null, string? Error = null, DateTimeOffset? AsOf = null, string? ErrorCode = null)
{
    public static OverviewValue Failed(string why, string? code = null) => new(string.Empty, string.Empty, Error: why, ErrorCode: code);
}
