using Ship.Broker.Core.Admin;
using Ship.Broker.Core.AdminCreate;
using Ship.Channel;

namespace Ship.Broker.Core.ImportExport;

/// <summary>An import set up for this request: its options, checked and read as the admin.</summary>
internal sealed class ImportSetup(ImportOptions options, IReadOnlySet<AdminObjectKind> kinds, DirectorySchema schema)
{
    public ImportOptions Options => options;

    public IReadOnlySet<AdminObjectKind> Kinds => kinds;

    public DirectorySchema Schema => schema;

    /// <summary>For new users: where they go, and the template, suffixes and flags they get.</summary>
    public AdminEntry? Parent { get; init; }

    public ResolvedTemplate? Template { get; init; }

    public IReadOnlyList<string> UpnSuffixes { get; init; } = [];

    public string? DefaultSuffix { get; init; }

    public bool MustChangePassword { get; init; } = true;

    public bool PasswordNeverExpires { get; init; }

    public bool Disabled { get; init; }

    /// <summary>Groups named in this request, each looked up once.</summary>
    public Dictionary<string, (AdminObjectState? Group, string? Problem)> Groups { get; } = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>Whether joining each of those groups makes someone a SHIP admin and so needs a fresh sign-in.</summary>
    public Dictionary<Guid, bool> MakesAdmin { get; } = [];
}
