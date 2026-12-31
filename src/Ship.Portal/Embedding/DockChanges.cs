using System.Security.Claims;
using Ship.Channel;
using Ship.Core.Dock;
using Ship.Portal.Auth;
using Ship.Portal.Broker;

namespace Ship.Portal.Embedding;

/// <summary>
/// The users and groups saved in this request or circuit, for Dock 1.5's <c>dock:changed</c> (§8.2): the client that made
/// a save reports it once it has committed, and a framed page passes it on to its host, which then reads SHIP's directory feed
/// again. A hint and nothing more: only the kind and the objectGUID, never who did it or what changed. Scoped, like the page it
/// belongs to.
/// </summary>
internal sealed class DockChanges(BrokerHub hub)
{
    public const string UserKind = DockProtocol.SubjectKinds.User;
    public const string GroupKind = DockProtocol.SubjectKinds.Group;

    /// <summary>A save committed: <c>user</c> or <c>group</c>, and the objectGUID.</summary>
    public event Action<string, Guid>? Saved;

    public void User(Guid id) => Report(UserKind, id);

    public void Group(Guid id) => Report(GroupKind, id);

    /// <summary>The signed-in person's own account (their profile, password or sign-in settings).</summary>
    public void Own(ClaimsPrincipal? user)
    {
        if (user is not null && Guid.TryParse(ShipClaims.DockPersonOf(user), out var id))
        {
            User(id);
        }
    }

    /// <summary>An object of the console: only users and groups have a hint; anything else (an OU, a computer) has none.</summary>
    public void Object(AdminObjectKind kind, Guid id)
    {
        if (kind == AdminObjectKind.User)
        {
            User(id);
        }
        else if (kind == AdminObjectKind.Group)
        {
            Group(id);
        }
    }

    // A directory without objectGUID (OpenLDAP, whose entryUUID would look like one) never sends a hint (§17).
    private void Report(string kind, Guid id)
    {
        if (id != Guid.Empty && hub.Status.Hello?.NoObjectGuid != true)
        {
            Saved?.Invoke(kind, id);
        }
    }
}
