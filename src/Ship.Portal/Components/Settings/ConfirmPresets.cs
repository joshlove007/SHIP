using System.Text.Json.Nodes;
using Ship.Channel;

namespace Ship.Portal.Components.Settings;

/// <summary>The one-click choices beside the "Confirm it's you" switch, as changes to the Directory admin section's draft.</summary>
internal static class ConfirmPresets
{
    public const string Switch = "ConfirmItsYou";

    // The groups' settings, with the choice each starts at.
    private static readonly (string Key, ConfirmChoice Recommended)[] Groups =
    [
        ("ConfirmPasswordResets", ConfirmChoice.Follow),
        ("ConfirmAccountChanges", ConfirmChoice.Follow),
        ("ConfirmProtectedAccounts", ConfirmChoice.EveryTime),
        ("ConfirmTrustSettings", ConfirmChoice.EveryTime),
        ("ConfirmTakeoverSettings", ConfirmChoice.EveryTime),
        ("ConfirmSecrets", ConfirmChoice.EveryTime),
        ("ConfirmAppSecrets", ConfirmChoice.EveryTime),
        ("ConfirmHelpdesk", ConfirmChoice.Follow),
        ("ConfirmFamily", ConfirmChoice.Follow),
        ("ConfirmAccountSecurity", ConfirmChoice.EveryTime),
    ];

    /// <summary>The switch off and every group on Don't ask.</summary>
    public static void TurnOffEverything(JsonObject draft)
    {
        draft[Switch] = false;
        foreach (var (key, _) in Groups)
        {
            draft[key] = nameof(ConfirmChoice.DontAsk);
        }
    }

    /// <summary>The switch on, 8 hours, and each group as a new install has it.</summary>
    public static void Recommended(JsonObject draft)
    {
        draft[Switch] = true;
        draft["ConfirmEveryHours"] = 8;
        draft["ProtectedActionMaxSignInAge"] = "00:15:00";
        draft["RevealMaxSignInAge"] = "00:15:00";
        foreach (var (key, recommended) in Groups)
        {
            draft[key] = recommended.ToString();
        }
    }

    /// <summary>How many groups still ask every time.</summary>
    public static int AskingEveryTime(JsonObject draft) =>
        Groups.Count(group => draft[group.Key]?.GetValue<string>() is var choice &&
                              (choice ?? group.Recommended.ToString()) == nameof(ConfirmChoice.EveryTime));
}
