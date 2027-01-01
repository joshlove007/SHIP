namespace Ship.Tests;

/// <summary>
/// Docked user and group cards: the host's card title already names them, so SHIP's heading is for screen readers only, and
/// the detail labels don't wrap in a narrow card.
/// </summary>
public class SurfaceHeadingTests
{
    [Theory]
    [InlineData("AdminUserSurface.razor", "@user.Summary.DisplayName")]
    [InlineData("AdminGroupSurface.razor", "@summary.Name")]
    public void The_cards_heading_is_kept_for_screen_readers_but_not_shown(string file, string name)
    {
        var card = File.ReadAllText(Path.Combine(RepoRoot(), "src", "Ship.Portal", "Components", "Admin", file));

        Assert.Contains($"<MudText Typo=\"Typo.subtitle1\" HtmlTag=\"h1\" Class=\"ship-sr-only\">{name}</MudText>", card, StringComparison.Ordinal);
    }

    [Fact]
    public void The_user_card_still_shows_the_sign_in_name_and_confirms_name_the_person_from_ships_data()
    {
        var card = File.ReadAllText(Path.Combine(RepoRoot(), "src", "Ship.Portal", "Components", "Admin", "AdminUserSurface.razor"));

        Assert.Contains("<MudText Typo=\"Typo.body2\" Class=\"mud-text-secondary\" data-guard-identity>@user.Summary.UserPrincipalName</MudText>", card, StringComparison.Ordinal);
        Assert.Contains("ConfirmUserCommandAsync(user.Summary,", card, StringComparison.Ordinal);
    }

    [Fact]
    public void Labels_in_a_card_stay_on_one_line_and_stack_when_it_is_very_narrow()
    {
        var css = File.ReadAllText(Path.Combine(RepoRoot(), "src", "Ship.Portal", "wwwroot", "app.css"));

        Assert.Contains(".ship-surface-user .ship-details dt {\n  white-space: nowrap;\n}", css.ReplaceLineEndings("\n"), StringComparison.Ordinal);
        Assert.Contains("grid-template-columns: max-content minmax(0, 1fr);", css, StringComparison.Ordinal);
        Assert.Contains("@media (max-width: 299px) {\n  .ship-surface-user .ship-details {\n    grid-template-columns: minmax(0, 1fr);", css.ReplaceLineEndings("\n"), StringComparison.Ordinal);
        Assert.Contains(".ship-sr-only {", css, StringComparison.Ordinal);
    }

    private static string RepoRoot()
    {
        var directory = new DirectoryInfo(AppContext.BaseDirectory);
        while (!File.Exists(Path.Combine(directory!.FullName, "Ship.slnx")))
        {
            directory = directory.Parent;
        }

        return directory.FullName;
    }
}
