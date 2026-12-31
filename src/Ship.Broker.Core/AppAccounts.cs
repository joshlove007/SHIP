namespace Ship.Broker.Core;

/// <summary>
/// The read-only bind accounts SHIP's "Connect an app" page makes for LDAP apps. They exist for an app to look people up, never
/// for a person to sign in with, so every SHIP sign-in path refuses them (<see cref="AccountPolicy.CanSignIn"/>). An account is
/// one when it is in the OU, or a member of the group, that the broker recorded by objectGUID (<see cref="AppAccountRecords"/>).
/// Both are checked because an admin may have moved the account, or added another one to the group by hand. Names don't matter:
/// renaming the recorded objects changes nothing, and another OU or group with the same name has no effect.
/// </summary>
public static class AppAccounts
{
    /// <summary>The name of the OU SHIP makes for the accounts, at the top of the domain.</summary>
    public const string OuName = "SHIP Apps";

    /// <summary>The name of the group SHIP makes in it, which every one of the accounts is a member of.</summary>
    public const string GroupName = "SHIP App Readers";

    /// <summary>What an admin is told when adding their own account to the readers group.</summary>
    public const string SelfJoinMessage =
        "You can't add yourself to SHIP App Readers: its members can't sign in to SHIP, so you'd be locked out.";

    /// <summary>What an admin is told when adding anything from outside the app accounts OU to the readers group.</summary>
    public const string OutsideJoinMessage =
        "SHIP App Readers is only for the app accounts in the SHIP Apps OU, because its members can't sign in to SHIP. Use another group.";

    /// <summary>What an admin is told when renaming or moving the recorded OU or group.</summary>
    public const string FixedMessage =
        "SHIP doesn't rename or move the OU or group that hold the app accounts, which can't sign in to SHIP. They stay where they are.";

    /// <summary>What an admin is told when moving their own account into the app accounts OU.</summary>
    public const string SelfMoveMessage = "Accounts in the SHIP Apps OU can't sign in to SHIP, so you can't move yourself into it.";
}
