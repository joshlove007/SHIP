namespace Ship.Channel;

/// <summary>The broker's record of the app accounts "Connect an app" makes.</summary>
public static class AppAccountOperations
{
    /// <summary>
    /// What is recorded and still there. Payload: <see cref="SessionRequest"/>. The record itself is written when SHIP creates
    /// the SHIP Apps OU and the group in it (<see cref="AdminCreateOperations.Create"/>).
    /// </summary>
    public const string Get = "admin.apps.get";
}

/// <summary>The objectGUIDs of the recorded OU and group.</summary>
/// <param name="Ou">Null when none is recorded or the recorded one no longer exists.</param>
/// <param name="Group">Null when none is recorded or the recorded one no longer exists.</param>
/// <param name="OuGone">An OU was recorded and no longer exists.</param>
/// <param name="GroupGone">A group was recorded and no longer exists.</param>
/// <param name="Unrecorded">
/// Neither is on record, yet the directory has an OU or group with those names, so app accounts in it can sign in to SHIP.
/// </param>
public sealed record AppAccountObjects(Guid? Ou, Guid? Group, bool OuGone = false, bool GroupGone = false, bool Unrecorded = false);
