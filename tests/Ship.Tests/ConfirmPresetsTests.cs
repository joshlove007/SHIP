using System.Text.Json.Nodes;
using Ship.Broker.Core.Admin;
using Ship.Channel;
using Ship.Portal.Components.Settings;

namespace Ship.Tests;

public class ConfirmPresetsTests
{
    private static string Choices(AdminPolicy policy) => string.Join(",", Enum.GetValues<ConfirmGroup>().Select(policy.ChoiceFor));

    private static readonly System.Text.Json.JsonSerializerOptions Options = new() { Converters = { new System.Text.Json.Serialization.JsonStringEnumConverter() } };

    private static AdminPolicy Bind(JsonObject draft) => System.Text.Json.JsonSerializer.Deserialize<AdminPolicy>(draft, Options)!;

    [Fact]
    public void Turning_everything_off_leaves_no_group_asking()
    {
        var draft = new JsonObject();

        ConfirmPresets.TurnOffEverything(draft);
        var policy = Bind(draft);

        Assert.False(policy.ConfirmItsYou);
        Assert.All(Enum.GetValues<ConfirmGroup>(), group => Assert.Equal(ConfirmChoice.DontAsk, policy.ChoiceFor(group)));
        Assert.Equal(0, ConfirmPresets.AskingEveryTime(draft));
    }

    [Fact]
    public void Recommended_is_what_a_new_install_has()
    {
        var draft = new JsonObject();
        ConfirmPresets.TurnOffEverything(draft);

        draft["ProtectedActionMaxSignInAge"] = "08:00:00";
        draft["RevealMaxSignInAge"] = "08:00:00";

        ConfirmPresets.Recommended(draft);
        var policy = Bind(draft);
        var standard = new AdminPolicy();

        Assert.True(policy.ConfirmItsYou);
        Assert.Equal(standard.ConfirmEveryHours, policy.ConfirmEveryHours);
        Assert.Equal(Choices(standard), Choices(policy));
        Assert.Equal(standard.ProtectedActionMaxSignInAge, policy.ProtectedActionMaxSignInAge);
        Assert.Equal(standard.RevealMaxSignInAge, policy.RevealMaxSignInAge);
        Assert.Equal(6, ConfirmPresets.AskingEveryTime(draft));
    }
}
