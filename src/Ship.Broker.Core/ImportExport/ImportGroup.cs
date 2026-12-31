namespace Ship.Broker.Core.ImportExport;

/// <summary>A group a row joins or leaves, as read just now.</summary>
internal sealed record ImportGroup(Guid Id, string Name, bool IsProtected = false, bool MakesAdmin = false);
