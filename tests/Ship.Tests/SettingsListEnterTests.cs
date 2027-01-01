using Ship.Channel;
using Ship.Portal.Components.Settings;

namespace Ship.Tests;

/// <summary>Enter in a list of directory names (SH-12): it picks the suggestion on show, or adds what was typed at once.</summary>
public class SettingsListEnterTests
{
    [Theory]
    [InlineData("Made Up Group", 0, false, true)]
    [InlineData("Made Up Group", 0, true, true)]
    [InlineData("Staf", 3, true, false)]
    // "Staf", the suggestions come, Escape closes them, then Enter: the typed name is added.
    [InlineData("Staf", 3, false, true)]
    [InlineData("", 0, false, false)]
    [InlineData("", 4, true, false)]
    public void Enter_adds_the_typed_name_only_when_no_suggestion_is_on_show(string typed, int shown, bool open, bool adds) =>
        Assert.Equal(adds, DirectoryPicker.EntersTyped(typed, shown, open));

    [Fact]
    public async Task A_search_that_fails_after_one_that_found_something_leaves_nothing_on_show()
    {
        var calls = 0;
        Task<IReadOnlyList<SettingsDirectoryEntry>> Search(SettingsDirectoryKind kind, string? text, CancellationToken cancellationToken) =>
            ++calls == 1
                ? Task.FromResult<IReadOnlyList<SettingsDirectoryEntry>>([new SettingsDirectoryEntry("Staff", "CN=Staff")])
                : throw new InvalidOperationException("The directory can't be searched.");

        var first = await DirectoryPicker.SearchOnceAsync(Search, SettingsDirectoryKind.Group, "Staf", CancellationToken.None);
        var second = await DirectoryPicker.SearchOnceAsync(Search, SettingsDirectoryKind.Group, "Staff X", CancellationToken.None);

        Assert.Single(first.Found);
        Assert.Empty(second.Found);
        Assert.Equal("The directory can't be searched.", second.Failed);
        // So Enter adds what was typed.
        Assert.True(DirectoryPicker.EntersTyped("Staff X", second.Found.Count, open: true));
    }

    [Fact]
    public void The_list_takes_the_typed_name_from_the_pickers_own_enter_with_no_timer()
    {
        var editor = File.ReadAllText(Path.Combine(RepoRoot(), "src", "Ship.Portal", "Components", "Settings", "TextListEditor.razor"));

        // A timer would let a key pressed right after Enter change what's added ("Made Up Group", Enter, "B").
        Assert.Contains("EnterTyped=\"Add\"", editor, StringComparison.Ordinal);
        Assert.DoesNotContain("Task.Delay", editor, StringComparison.Ordinal);
    }

    private static string RepoRoot()
    {
        var directory = new DirectoryInfo(AppContext.BaseDirectory);
        while (directory is not null && !File.Exists(Path.Combine(directory.FullName, "Ship.slnx")))
        {
            directory = directory.Parent;
        }

        return directory?.FullName ?? throw new InvalidOperationException("Ship.slnx wasn't found above the test folder.");
    }
}
