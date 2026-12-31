namespace Ship.Portal.Auth;

/// <summary>What admins are told while Microsoft's ID tokens arrive without <c>auth_time</c> (docs/entra.md).</summary>
internal static class EntraSignInTimeWarning
{
    public const string Message = "Microsoft isn't sending the sign-in time, so SHIP asks you to sign in again, and apps that sign in with SHIP turn Microsoft sign-ins away. Add the auth_time optional claim to your app registration.";

    public const string Steps =
        "In the Microsoft Entra admin center, open App registrations and pick SHIP's app. Choose Token configuration, then Add optional claim, " +
        "choose ID, tick auth_time and select Add. Then sign out of SHIP and sign in with Microsoft again, and this warning goes away.";
}
