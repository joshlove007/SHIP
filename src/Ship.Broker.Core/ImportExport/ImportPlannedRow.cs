using Ship.Channel;

namespace Ship.Broker.Core.ImportExport;

/// <summary>A row the preview said would change, as the plan keeps it: the row without its password, and what it would do.</summary>
/// <param name="PasswordDigest">For plans that take passwords from the file: a keyed hash of the row's password, so applying can tell it's the same one without keeping it.</param>
internal sealed record ImportPlannedRow(AdminImportRow Row, string Fingerprint, string? Target, byte[]? PasswordDigest);
