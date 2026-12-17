using Ship.Core.Naming;

namespace Ship.Tests.Naming;

public class AccountNameGeneratorTests
{
    private readonly AccountNameGenerator _generator = new("josh-nas.com");

    [Fact]
    public void Builds_names_like_the_pwm_registration_script()
    {
        var names = _generator.Generate("Joshua", "M", "Lovelace");

        Assert.Equal("joshua.lovelace", names.SamAccountName);
        Assert.Equal("joshua.lovelace@josh-nas.com", names.UserPrincipalName);
        Assert.Equal("joshua.lovelace@josh-nas.com", names.Mail);
        Assert.Equal("Joshua M. Lovelace", names.DisplayName);
        Assert.Equal("Joshua M. Lovelace", names.CommonName);
    }

    [Fact]
    public void Leaves_out_the_middle_initial_when_there_is_none_and_does_not_double_the_period()
    {
        Assert.Equal("Joshua Lovelace", _generator.Generate("Joshua", "  ", "Lovelace").DisplayName);
        Assert.Equal("Joshua M. Lovelace", _generator.Generate("Joshua", "M.", "Lovelace").DisplayName);
    }

    [Fact]
    public void Truncates_sam_account_name_to_twenty_characters_without_a_trailing_period()
    {
        var names = _generator.Generate("Testington", null, "Testerburg");

        Assert.Equal("testington.testerbur", names.SamAccountName);
        Assert.Equal("testington.testerburg@josh-nas.com", names.UserPrincipalName);

        // "abcdefghijklmnopqrs." would end in a period at 20 characters
        Assert.Equal("abcdefghijklmnopqrs", _generator.Generate("Abcdefghijklmnopqrs", null, "Smith").SamAccountName);
    }

    [Fact]
    public void Folds_accents_and_drops_characters_that_are_not_valid_in_a_login()
    {
        var names = _generator.Generate("José María", null, "O'Brien-Smith");

        Assert.Equal("josemaria.obriensmit", names.SamAccountName);
        Assert.Equal("josemaria.obriensmith@josh-nas.com", names.UserPrincipalName);
        Assert.Equal("José María O'Brien-Smith", names.DisplayName);
    }

    [Fact]
    public void Adds_a_number_to_every_name_when_resolving_a_collision()
    {
        var names = _generator.Generate("Testington", null, "Testerburg", uniquenessIndex: 2);

        Assert.Equal("testington.testerbu2", names.SamAccountName);
        Assert.Equal("testington.testerburg2@josh-nas.com", names.UserPrincipalName);
        Assert.Equal("Testington Testerburg 2", names.CommonName);
    }

    [Theory]
    [InlineData("", "Smith")]
    [InlineData("Ann", " ")]
    [InlineData("李", "Smith")]
    public void Rejects_names_that_cannot_produce_a_login(string given, string surname)
    {
        Assert.Throws<ArgumentException>(() => _generator.Generate(given, null, surname));
    }
}
