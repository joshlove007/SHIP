using Ship.Channel;

namespace Ship.Broker.Core.ImportExport;

/// <summary>The import settings a plan keeps, so applying sets the import up again exactly as the preview did.</summary>
/// <param name="Columns">The attributes the rows carry values for, as the schema names them.</param>
internal sealed record ImportOptions(
    AdminImportMode Mode,
    AdminImportMatch Match,
    Guid? Parent,
    string? Template,
    bool PasswordsFromFile,
    bool ClearEmptyValues,
    IReadOnlyList<string> Columns);
