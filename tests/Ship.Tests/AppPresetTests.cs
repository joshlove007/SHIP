using System.ComponentModel.DataAnnotations;
using System.Text.Json;
using Ship.Broker.Core.Oidc;
using Ship.Portal.Oidc;

namespace Ship.Tests;

public class AppPresetTests
{
    public static TheoryData<string> Names => [.. AppPreset.All.Select(preset => preset.Name)];

    [Theory]
    [MemberData(nameof(Names))]
    public void Every_preset_makes_an_app_the_broker_accepts(string name)
    {
        var preset = AppPreset.All.Single(item => item.Name == name);
        var address = AppPreset.Address(preset.AddressExample + "/");
        Assert.Equal(preset.AddressExample, address);

        var client = JsonSerializer.Deserialize<OidcClient>(preset.Client(address!, preset.ClientId, ["everyone"]))!;

        var problems = new List<ValidationResult>();
        Assert.True(Validator.TryValidateObject(client, new ValidationContext(client), problems, validateAllProperties: true),
            string.Join(" ", problems.Select(problem => problem.ErrorMessage)));
        Assert.NotEmpty(client.RedirectUris);
        Assert.All(client.RedirectUris, uri => Assert.StartsWith(address!, uri, StringComparison.Ordinal));
        var settings = preset.Settings("https://ship.example.com", preset.ClientId, "the-secret", address!);
        Assert.Contains(settings, setting => setting.Value.Contains("the-secret", StringComparison.Ordinal));
    }

    [Theory]
    [InlineData("https://Grafana.example.com:443/", "https://grafana.example.com")]
    [InlineData(" https://pve.example.com:8006 ", "https://pve.example.com:8006")]
    [InlineData("http://localhost:3000/", "http://localhost:3000")]
    public void An_address_is_reduced_to_scheme_host_and_port(string typed, string expected) => Assert.Equal(expected, AppPreset.Address(typed));

    [Theory]
    [InlineData("grafana.example.com")]
    [InlineData("http://grafana.example.com")]
    [InlineData("https://jane@grafana.example.com")]
    [InlineData("https://grafana.example.com/?x=1")]
    [InlineData("https://grafana.example.com/login")]
    [InlineData("https://app.example.com/login?x=1")]
    [InlineData("https://grafana.example.com/#/home")]
    public void An_address_SHIP_would_refuse_is_refused_in_the_dialog(string typed) => Assert.Null(AppPreset.Address(typed));
}
