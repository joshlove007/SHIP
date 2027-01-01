using Ship.Channel;

namespace Ship.Portal.Auth;

/// <summary>What the code and set-up pages of the second sign-in step say about an error.</summary>
internal static class SecondFactorText
{
    public static string? Describe(string? error) => error switch
    {
        null or "" => null,
        "missing" => "Enter the code from your authenticator app.",
        AuthenticatorErrorCodes.InvalidCode => "That code didn't work. Enter the newest code from your app (check that the time on your phone is right), or a recovery code. After several wrong codes, codes are refused for a while.",
        AuthenticatorErrorCodes.NotSaved => "Your authenticator app couldn't be saved, or that recovery code couldn't be used right now. Try again, or ask your administrator.",
        "passkey_missing" => "Your browser didn't give SHIP a passkey. Try again, or enter the code from your authenticator app.",
        PasskeyErrorCodes.NotAccepted => "That passkey didn't work. Try again, or enter the code from your authenticator app or a recovery code. After several wrong tries, sign-in is paused for a while.",
        BrokerErrorCodes.Throttled => "Too many attempts. Wait a few minutes and try again.",
        BrokerErrorCodes.Unavailable => "Sign-in is temporarily unavailable. Try again shortly.",
        _ => "Something went wrong. Try again.",
    };
}
