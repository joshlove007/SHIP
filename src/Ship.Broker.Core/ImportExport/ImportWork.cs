using System.Globalization;
using System.Text;
using Ship.Channel;

namespace Ship.Broker.Core.ImportExport;

/// <summary>
/// What one row would do, as read and checked just now: shown in the preview, and compared when the row is applied
/// (<see cref="Fingerprint"/>), so applying does exactly what the preview showed or nothing.
/// </summary>
/// <param name="Changes">What changes, one line each, for the admin. Never a password.</param>
internal sealed record ImportWork(
    int Line,
    AdminImportRowAction Action,
    string? Target,
    Guid? TargetId,
    IReadOnlyList<string> Changes,
    string? Problem = null,
    string? Code = null)
{
    /// <summary>Attribute changes: on the object found, or on a new user once it exists (after its template's values).</summary>
    public IReadOnlyList<AdminAttributeEdit> Edits { get; init; } = [];

    public IReadOnlyList<ImportGroup> Join { get; init; } = [];

    public IReadOnlyList<ImportGroup> Leave { get; init; } = [];

    /// <summary>For a new user: the creation, without its password.</summary>
    public AdminCreateRequest? Create { get; init; }

    /// <summary>For a new user from a template: what the template writes, as it resolved (the create operation resolves it again).</summary>
    public string? Template { get; init; }

    public AdminImportPreviewRow ToRow() => new(Line, Action, Target, TargetId, Changes, Problem, Code);

    public static ImportWork Skip(int line, string? target, Guid? id, string problem, string code) => new(line, AdminImportRowAction.Skip, target, id, [], problem, code);

    /// <summary>Everything this row would write, and to what, in one string; never the password.</summary>
    public string Fingerprint
    {
        get
        {
            var text = new StringBuilder();
            void Add(string? value) => text.Append(value?.Length.ToString(CultureInfo.InvariantCulture)).Append(':').Append(value).Append('|');
            Add(Action.ToString());
            Add(TargetId?.ToString("D"));
            foreach (var edit in Edits)
            {
                Add(edit.Name);
                Add(string.Join('\u0001', edit.Remove));
                Add(string.Join('\u0001', edit.Add));
            }

            Add("join");
            foreach (var group in Join)
            {
                Add(group.Id.ToString("D"));
            }

            Add("leave");
            foreach (var group in Leave)
            {
                Add(group.Id.ToString("D"));
            }

            Add(Template);

            if (Create is { } create)
            {
                Add(create.Kind.ToString());
                Add(create.Parent);
                Add(create.Name);
                Add(create.Template);
                Add(create.Description);
                Add(string.Join('\u0001', create.MemberOf ?? []));
                if (create.User is { } user)
                {
                    Add(user.GivenName);
                    Add(user.Initials);
                    Add(user.Surname);
                    Add(user.DisplayName);
                    Add(user.UpnPrefix);
                    Add(user.UpnSuffix);
                    Add(user.SamAccountName);
                    Add(user.Mail);
                    Add(user.MustChangePassword.ToString());
                    Add(user.PasswordNeverExpires.ToString());
                    Add(user.Disabled.ToString());
                }
            }

            return text.ToString();
        }
    }
}
