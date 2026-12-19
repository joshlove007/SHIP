using Ship.Broker.Core.Operations;

namespace Ship.Broker.Core.History;

/// <summary>What one event says beyond its ID, time and level: the request's <see cref="AuditScope"/> lines and the message.</summary>
/// <param name="Category">The class that wrote it.</param>
/// <param name="Targets">objectGUIDs and SIDs the request was about.</param>
/// <param name="Message">The message as it's shown: without error details, and cut at <see cref="AuditRecordText.MaxMessageLength"/>.</param>
public sealed record AuditRecordFields(string? Category, string? Operation, string? Actor, string? ActorSid, IReadOnlyList<string> Targets, string Message)
{
    /// <summary>The whole message without error details, for searching; never shown.</summary>
    public string Text { get; init; } = string.Empty;
}
