using Ship.Broker.Core.DirectoryFeed;
using Ship.Channel;

namespace Ship.Tests.Broker;

public class PersonKindTests
{
    private static FeedSourceUser User(string sam, string rid = "1105", string? mail = null, bool critical = false, bool spn = false, string? description = null) =>
        new(Guid.NewGuid(), sam, sam, mail, Enabled: true, Locked: false, "S-1-5-21-1-2-3-513", "S-1-5-21-1-2-3-" + rid, AppAccount: false, critical, spn, description);

    [Theory]
    [InlineData("ann", null)]
    [InlineData("krbtgt_12345", DirectoryFeedKinds.System)]
    [InlineData("MSOL_0123456789ab", DirectoryFeedKinds.Service)]
    [InlineData("AAD_0123456789ab", DirectoryFeedKinds.Service)]
    [InlineData("MSOL_notanid", null)]
    [InlineData("noreply", DirectoryFeedKinds.Service)]
    [InlineData("no-reply", DirectoryFeedKinds.Service)]
    [InlineData("postmaster", DirectoryFeedKinds.Service)]
    [InlineData("noreplyfan", null)]
    [InlineData("donotreply", DirectoryFeedKinds.Service)]
    [InlineData("do-not-reply", DirectoryFeedKinds.Service)]
    [InlineData("do-notreply", null)]
    [InlineData("donot-reply", null)]
    public void Names_decide_only_what_they_clearly_say(string sam, string? kind) => Assert.Equal(kind, PersonKinds.Classify(User(sam), null, null));

    [Theory]
    [InlineData("500", DirectoryFeedKinds.System)]
    [InlineData("503", DirectoryFeedKinds.System)]
    [InlineData("504", DirectoryFeedKinds.System)]
    [InlineData("505", null)]
    [InlineData("1500", null)]
    public void The_well_known_accounts_are_system_by_their_rid(string rid, string? kind) =>
        Assert.Equal(kind, PersonKinds.Classify(User("renamed", rid), null, null));

    [Fact]
    public void Attributes_and_the_mail_settings_mark_service_accounts()
    {
        Assert.Equal(DirectoryFeedKinds.System, PersonKinds.Classify(User("defaultaccount", critical: true), null, null));
        Assert.Equal(DirectoryFeedKinds.Service, PersonKinds.Classify(User("sql", spn: true), null, null));
        Assert.Equal(DirectoryFeedKinds.Service, PersonKinds.Classify(User("sync", description: "Account created by Microsoft Azure Active Directory Connect with installation identifier x"), null, null));
        Assert.Equal(DirectoryFeedKinds.Service, PersonKinds.Classify(User("shipmail"), null, "shipmail"));
        Assert.Equal(DirectoryFeedKinds.Service, PersonKinds.Classify(User("alerts", mail: "do-not-reply@example.test"), null, null));
        Assert.Null(PersonKinds.Classify(User("ann", mail: "ann@example.test"), null, "shipmail"));
    }

    [Theory]
    [InlineData("EXAMPLE\\shipmail", "shipmail", null, null, true)]
    [InlineData("shipmail", "shipmail", null, null, true)]
    [InlineData("shipmail@example.test", "other", "shipmail@example.test", null, true)]
    [InlineData("shipmail@example.test", "other", null, "shipmail@example.test", true)]
    // Sending through an outside mail service as ann@example.com never makes the domain's own ann a service account.
    [InlineData("ann@example.com", "ann", "ann@example.test", "ann@example.test", false)]
    [InlineData("ann@example.com", "ann", null, null, false)]
    public void The_smtp_login_matches_the_whole_address_or_the_account_name_never_part_of_one(string login, string sam, string? mail, string? upn, bool service) =>
        Assert.Equal(service ? DirectoryFeedKinds.Service : null, PersonKinds.Classify(User(sam, mail: mail) with { UserPrincipalName = upn }, null, login));

    [Fact]
    public void The_from_address_alone_doesnt_make_an_account_a_service()
    {
        var kinds = new PersonKinds(new InMemoryPersonKindStore(), new FixedMail(new Ship.Broker.Core.Mail.MailPolicy { Username = "relay@example.com", From = "Ann <ann@example.test>" }));

        Assert.Null(kinds.Rules()(User("ann", mail: "ann@example.test")));
    }

    [Fact]
    public void This_is_a_person_overrides_the_system_rule_for_the_built_in_administrator_only()
    {
        Assert.Null(PersonKinds.Classify(User("administrator", "500", critical: true), true, null));
        Assert.Null(PersonKinds.Classify(User("renamed-admin", "500"), true, null));
        Assert.Equal(DirectoryFeedKinds.System, PersonKinds.Classify(User("administrator", "500", critical: true), null, null));
        Assert.Equal(DirectoryFeedKinds.System, PersonKinds.Classify(User("guest", "501", critical: true), true, null));
        Assert.Equal(DirectoryFeedKinds.System, PersonKinds.Classify(User("defaultaccount", "503", critical: true), true, null));
        Assert.Equal(DirectoryFeedKinds.System, PersonKinds.Classify(User("krbtgt_7"), true, null));
        // Never over the mail account, the Administrator included.
        Assert.Equal(DirectoryFeedKinds.Service, PersonKinds.Classify(User("administrator", "500", critical: true), true, "administrator"));
    }

    [Fact]
    public void When_both_switches_are_recorded_this_is_a_person_wins()
    {
        var ann = Guid.NewGuid();
        var store = new InMemoryPersonKindStore();
        store.Write($$"""{ "version": "1", "people": ["{{ann}}"], "notPeople": ["{{ann}}"] }""");

        Assert.True(new PersonKinds(store).Choice(ann));
        Assert.Null(new PersonKinds(store).Rules()(User("ann") with { Id = ann, ServicePrincipal = true }));
    }

    [Theory]
    [InlineData("servicePrincipalName", 1, true)]
    [InlineData("servicePrincipalName", 0, false)]
    [InlineData("servicePrincipalName;range=0-1499", 1500, true)]
    [InlineData("serviceprincipalname;Range=0-*", 3, true)]
    [InlineData("servicePrincipalNameX", 1, false)]
    [InlineData("description", 1, false)]
    public void An_spn_counts_however_the_directory_returns_it(string name, int count, bool present)
    {
        // A ranged answer comes with the plain name empty beside it.
        (string, int)[] returned = name.Contains(';', StringComparison.Ordinal) ? [("servicePrincipalName", 0), (name, count)] : [(name, count)];

        Assert.Equal(present, LdapAttributes.HasValues(returned, "servicePrincipalName"));
    }

    [Fact]
    public void An_admins_choice_overrides_the_guesses_but_never_a_system_account_or_the_mail_account()
    {
        Assert.Null(PersonKinds.Classify(User("sql", spn: true), true, null));
        Assert.Equal(DirectoryFeedKinds.Service, PersonKinds.Classify(User("ann"), false, null));
        Assert.Equal(DirectoryFeedKinds.System, PersonKinds.Classify(User("krbtgt_9"), true, null));
        Assert.Equal(DirectoryFeedKinds.System, PersonKinds.Classify(User("defaultaccount", critical: true), true, null));
        Assert.Equal(DirectoryFeedKinds.Service, PersonKinds.Classify(User("shipmail"), true, "shipmail"));
    }

    [Fact]
    public void A_mail_section_that_cant_be_used_is_no_mail_account_and_the_other_rules_still_apply()
    {
        var kinds = new PersonKinds(new InMemoryPersonKindStore(), new BrokenMail());
        var rules = kinds.Rules();

        Assert.Null(rules(User("shipmail")));
        Assert.Equal(DirectoryFeedKinds.Service, rules(User("sql", spn: true)));
    }

    [Fact]
    public void A_file_damaged_after_it_was_read_is_noticed_and_never_saved_over()
    {
        var store = new InMemoryPersonKindStore();
        var kinds = new PersonKinds(store);
        var ann = Guid.NewGuid();
        kinds.SetChoice(ann, false);
        Assert.Equal(DirectoryFeedKinds.Service, kinds.Rules()(User("ann") with { Id = ann }));

        store.Write("{ damaged");

        Assert.Null(kinds.Rules()(User("ann") with { Id = ann }));
        Assert.ThrowsAny<Exception>(() => kinds.SetChoice(Guid.NewGuid(), true));
        Assert.Equal("{ damaged", store.Read());
    }

    [Theory]
    [InlineData("{ \"people\": [] }")]
    [InlineData("{ \"version\": \"2\", \"people\": [] }")]
    public void A_file_without_a_version_this_ship_knows_is_kept(string text)
    {
        var store = new InMemoryPersonKindStore();
        store.Write(text);
        var kinds = new PersonKinds(store);

        Assert.Null(kinds.Choice(Guid.NewGuid()));
        Assert.ThrowsAny<Exception>(() => kinds.SetChoice(Guid.NewGuid(), false));
        Assert.Equal(text, store.Read());
    }

    private sealed class FixedMail(Ship.Broker.Core.Mail.MailPolicy value) : Microsoft.Extensions.Options.IOptionsMonitor<Ship.Broker.Core.Mail.MailPolicy>
    {
        public Ship.Broker.Core.Mail.MailPolicy CurrentValue => value;

        public Ship.Broker.Core.Mail.MailPolicy Get(string? name) => value;

        public IDisposable? OnChange(Action<Ship.Broker.Core.Mail.MailPolicy, string?> listener) => null;
    }

    private sealed class BrokenMail : Microsoft.Extensions.Options.IOptionsMonitor<Ship.Broker.Core.Mail.MailPolicy>
    {
        public Ship.Broker.Core.Mail.MailPolicy CurrentValue => throw new InvalidOperationException("The Mail section breaks its rules.");

        public Ship.Broker.Core.Mail.MailPolicy Get(string? name) => CurrentValue;

        public IDisposable? OnChange(Action<Ship.Broker.Core.Mail.MailPolicy, string?> listener) => null;
    }

    [Fact]
    public void Choices_are_saved_and_read_again_and_a_broken_file_reads_as_none()
    {
        var store = new InMemoryPersonKindStore();
        var ann = Guid.NewGuid();
        new PersonKinds(store).SetChoice(ann, false);

        Assert.False(new PersonKinds(store).Choice(ann));

        store.Write("{ not json");
        var broken = new PersonKinds(store);
        Assert.Null(broken.Choice(ann));
        Assert.ThrowsAny<Exception>(() => broken.SetChoice(ann, true));
        Assert.Equal("{ not json", store.Read());
    }
}
