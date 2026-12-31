using Ship.Portal.Settings;

namespace Ship.Tests;

/// <summary>The mode choice (Home and homelab or Company AD): what a fresh or odd install gets, and what is kept.</summary>
public class ShipModeTests
{
    [Fact]
    public void An_install_with_no_mode_file_stays_Company_AD()
    {
        using var folder = new TempDirectory();

        var store = new ShipModeStore(folder.Path);

        Assert.Equal(ShipMode.CompanyAd, store.Current.Mode);
        Assert.False(store.IsHome);
        Assert.False(File.Exists(Path.Combine(folder.Path, ShipModeStore.FileName)));
    }

    [Theory]
    [InlineData("not json")]
    [InlineData("""{"mode":"nonsense"}""")]
    [InlineData("""{"mode":7}""")]
    [InlineData("[]")]
    public void A_mode_file_that_cannot_be_read_means_Company_AD(string text)
    {
        using var folder = new TempDirectory();
        File.WriteAllText(Path.Combine(folder.Path, ShipModeStore.FileName), text);

        Assert.Equal(new ModeChoice(), new ShipModeStore(folder.Path).Current);
    }

    [Fact]
    public void A_saved_choice_survives_a_restart_and_tells_listeners()
    {
        using var folder = new TempDirectory();
        var store = new ShipModeStore(folder.Path);
        var changes = 0;
        store.Changed += () => changes++;

        var (before, after) = store.Save(new ModeChoice(ShipMode.Home, DirectorySource.BuiltIn, FullDomainController: true));

        Assert.Equal(ShipMode.CompanyAd, before.Mode);
        Assert.Equal(new ModeChoice(ShipMode.Home, DirectorySource.BuiltIn, true), after);
        Assert.Equal(1, changes);
        Assert.Equal(after, new ShipModeStore(folder.Path).Current);

        store.Save(after);
        Assert.Equal(1, changes);
    }

    [Fact]
    public void The_full_domain_controller_is_off_unless_Home_mode_uses_the_built_in_directory()
    {
        using var folder = new TempDirectory();
        var store = new ShipModeStore(folder.Path);

        Assert.False(store.Save(new ModeChoice(ShipMode.Home, DirectorySource.Existing, FullDomainController: true)).After.FullDomainController);
        Assert.Equal(new ModeChoice(), store.Save(new ModeChoice(ShipMode.CompanyAd, DirectorySource.BuiltIn, FullDomainController: true)).After);
        Assert.False(new ModeChoice(ShipMode.Home, DirectorySource.BuiltIn).FullDomainController);
    }

    [Fact]
    public void A_hand_edited_full_domain_controller_flag_is_ignored_without_the_built_in_directory()
    {
        using var folder = new TempDirectory();
        File.WriteAllText(Path.Combine(folder.Path, ShipModeStore.FileName), """{"mode":"home","source":"existing","fullDomainController":true}""");

        var current = new ShipModeStore(folder.Path).Current;

        Assert.True(current.IsHome);
        Assert.False(current.FullDomainController);
    }

    [Fact]
    public void A_save_from_a_page_opened_before_someone_elses_change_is_refused()
    {
        using var folder = new TempDirectory();
        var store = new ShipModeStore(folder.Path);
        var loaded = store.Current;
        var theirs = store.Save(new ModeChoice(ShipMode.Home)).After;

        var mine = store.SaveIfUnchanged(loaded, new ModeChoice(ShipMode.Home, DirectorySource.BuiltIn));

        Assert.Null(mine);
        Assert.Equal(theirs, store.Current);
        Assert.Equal(theirs, new ShipModeStore(folder.Path).Current);
        Assert.NotNull(store.SaveIfUnchanged(theirs, new ModeChoice()));
        Assert.Equal(new ModeChoice(), store.Current);
    }

    [Fact]
    public void A_save_rereads_the_mode_file()
    {
        using var folder = new TempDirectory();
        var store = new ShipModeStore(folder.Path);
        File.WriteAllText(Path.Combine(folder.Path, ShipModeStore.FileName), """{"mode":"home","source":"existing"}""");

        Assert.Null(store.SaveIfUnchanged(new ModeChoice(), new ModeChoice(ShipMode.Home, DirectorySource.BuiltIn)));
        Assert.Equal(new ModeChoice(ShipMode.Home), store.Current);
    }

    [Fact]
    public void Saving_a_mode_that_does_not_exist_is_refused()
    {
        using var folder = new TempDirectory();

        Assert.Throws<ArgumentException>(() => new ShipModeStore(folder.Path).Save(new ModeChoice((ShipMode)9)));
    }
}
