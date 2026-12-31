namespace Ship.Channel;

/// <summary>The broker's record of the app accounts "Connect an app" makes.</summary>
public static class AppAccountOperations
{
    /// <summary>
    /// Records the top-level SHIP Apps OU and the group in it by objectGUID, when not recorded yet, and returns what is
    /// recorded. Payload: <see cref="SessionRequest"/>.
    /// </summary>
    public const string Record = "admin.apps.record";
}

/// <summary>The objectGUIDs of the recorded OU and group; null for one that isn't there yet.</summary>
public sealed record AppAccountObjects(Guid? Ou, Guid? Group);
