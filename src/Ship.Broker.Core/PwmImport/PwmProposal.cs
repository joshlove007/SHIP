using System.Text.Json.Nodes;

namespace Ship.Broker.Core.PwmImport;

/// <summary>A SHIP setting a PWM configuration would set.</summary>
/// <param name="Section">The settings section, such as <c>Recovery</c>, or <see cref="Ship.Channel.PwmImportChange.BrandingSection"/>.</param>
/// <param name="Value">The value, in the JSON shape Settings takes.</param>
/// <param name="From">The PWM settings it comes from.</param>
public sealed record PwmProposal(string Section, string Setting, JsonNode? Value, IReadOnlyList<string> From)
{
    /// <summary>What the admin should know before choosing it.</summary>
    public string? Note { get; init; }

    /// <summary>Whether to pick it to start with. False when it would make SHIP less safe than PWM was, or is a guess.</summary>
    public bool Recommended { get; init; } = true;

    /// <summary>Picked to start with only while SHIP's setting is still empty or at its default (a guess, or a wider rule).</summary>
    public bool OnlyWhenUnset { get; init; }
}
