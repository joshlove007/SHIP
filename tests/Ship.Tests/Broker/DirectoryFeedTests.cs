using System.Globalization;
using System.Text.Json.Nodes;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Time.Testing;
using Ship.Broker.Core;
using Ship.Broker.Core.DirectoryFeed;
using Ship.Broker.Core.Operations;
using Ship.Broker.Core.Oidc;
using Ship.Broker.Core.Settings;
using Ship.Channel;

namespace Ship.Tests.Broker;

public class DirectoryFeedTests
{
    private static readonly Guid Ann = Id(1);
    private static readonly Guid Bob = Id(2);
    private static readonly Guid Cy = Id(3);
    private static readonly Guid Krbtgt = Id(4);
    private static readonly Guid Family = Id(10);
    private static readonly Guid Kids = Id(11);
    private static readonly Guid Staff = Id(12);
    private static readonly Guid Admins = Id(13);
    private static readonly Guid DomainUsers = Id(14);

    private readonly FakeTimeProvider _time = new(new DateTimeOffset(2026, 12, 30, 12, 0, 0, TimeSpan.Zero));
    private readonly FakeSource _source = new();
    private readonly DirectoryFeed _feed;

    private static readonly DirectoryFeedScope Scope = new("homeport", false, ["Family"], ["Admins", "Family"]);

    public DirectoryFeedTests()
    {
        _source.Users = [User(Ann, "ann"), User(Bob, "bob"), User(Cy, "cy"), User(Krbtgt, "krbtgt")];
        _source.Groups =
        [
            new(Family, "Family", "CN=Family,DC=example,DC=test", [Ann, Kids, Krbtgt], Sid(Family)),
            new(Kids, "Kids", "CN=Kids,DC=example,DC=test", [Bob], Sid(Kids)),
            new(Staff, "Staff", "CN=Staff,DC=example,DC=test", [Cy], Sid(Staff)),
            new(Admins, "Admins", "CN=Admins,DC=example,DC=test", [Ann, Cy], Sid(Admins)),
            new(DomainUsers, "Domain Users", "CN=Domain Users,DC=example,DC=test", [], Sid(DomainUsers)),
        ];
        _feed = new DirectoryFeed(_source, _time, NullLogger<DirectoryFeed>.Instance);
    }

    private static Guid Id(int number) => new($"00000000-0000-0000-0000-{number:D12}");

    private static string Sid(Guid group) => "S-1-5-21-1-2-3-" + int.Parse(group.ToString("N")[20..], CultureInfo.InvariantCulture);

    private static FeedSourceUser User(Guid id, string sam, bool enabled = true, bool locked = false, Guid? primaryGroup = null) =>
        new(id, sam, sam.ToUpperInvariant(), $"{sam}@example.test", enabled, locked, Sid(primaryGroup ?? DomainUsers),
            "S-1-5-21-1-2-3-" + (1000 + int.Parse(id.ToString("N")[20..], CultureInfo.InvariantCulture)));

    private async Task<(List<DirectoryFeedItem> Items, string Cursor)> SnapshotAsync(DirectoryFeedScope? scope = null, int limit = 100)
    {
        var items = new List<DirectoryFeedItem>();
        string? page = null;
        string? cursor = null;
        do
        {
            var outcome = await _feed.SnapshotAsync(scope ?? Scope, page, limit, TestContext.Current.CancellationToken);
            Assert.NotNull(outcome.Page);
            items.AddRange(outcome.Page.Items);
            cursor = outcome.Page.Cursor;
            page = outcome.Page.Next;
        }
        while (page is not null);
        return (items, cursor);
    }

    private Task<DirectoryFeed.Outcome> ChangesAsync(string cursor, DirectoryFeedScope? scope = null) =>
        _feed.ChangesAsync(scope ?? Scope, cursor, 100, TestContext.Current.CancellationToken);

    [Fact]
    public async Task A_snapshot_has_the_people_who_may_sign_in_and_the_filtered_groups_with_nameless_helpers_for_the_rest()
    {
        var (items, _) = await SnapshotAsync();

        // Ann (direct) and Bob (through Kids) may sign in; Cy isn't in Family; krbtgt is never shown.
        var users = items.Where(item => item.Type == DirectoryFeedTypes.User).ToDictionary(item => item.Id);
        Assert.Equal([Ann, Bob], users.Keys.Order());
        Assert.Equal("ann", users[Ann].Username);
        Assert.True(users[Ann].Enabled);
        Assert.False(users[Ann].Locked);

        var groups = items.Where(item => item.Type == DirectoryFeedTypes.Group).ToDictionary(item => item.Id);
        Assert.Equal([Family, Kids, Admins], groups.Keys.Order());
        Assert.Equal("Family", groups[Family].Name);
        Assert.Equal([Ann], groups[Family].Members);
        Assert.Equal([Kids], groups[Family].MemberGroups);
        // Kids isn't in the filter, so it's structure only: an id and its members, never a name.
        Assert.Null(groups[Kids].Name);
        Assert.True(groups[Kids].Hidden);
        Assert.Equal([Bob], groups[Kids].Members);
        // Cy isn't in the feed, so Admins doesn't name them.
        Assert.Equal([Ann], groups[Admins].Members);
        Assert.DoesNotContain(items, item => item.Id == Staff || item.Id == Cy || item.Id == Krbtgt);
    }

    [Theory]
    [InlineData("Domain Users")]
    [InlineData("Staff")]
    public async Task A_primary_group_counts_as_membership_though_member_never_lists_it(string allowed)
    {
        // Cy's primary group was changed to Staff; everyone else has Domain Users, whose member attribute is empty.
        _source.Users = [User(Ann, "ann"), User(Bob, "bob"), User(Cy, "cy", primaryGroup: Staff), User(Krbtgt, "krbtgt")];

        var (items, _) = await SnapshotAsync(new DirectoryFeedScope("homeport", false, [allowed], [allowed]));

        Guid[] expected = allowed == "Staff" ? [Cy] : [Ann, Bob];
        Assert.Equal(expected, items.Where(item => item.Type == DirectoryFeedTypes.User).Select(item => item.Id).Order());
        Assert.Equal(expected, Assert.Single(items, item => item.Type == DirectoryFeedTypes.Group).Members);
    }

    [Fact]
    public async Task A_group_nested_above_a_primary_group_has_its_people_too()
    {
        _source.Groups = [.. _source.Groups.Where(group => group.Id != Staff), new(Staff, "Staff", "CN=Staff,DC=example,DC=test", [DomainUsers], Sid(Staff))];

        var (items, _) = await SnapshotAsync(new DirectoryFeedScope("homeport", false, ["Staff"], []));

        Assert.Equal([Ann, Bob, Cy], items.Where(item => item.Type == DirectoryFeedTypes.User).Select(item => item.Id).Order());
    }

    [Fact]
    public async Task A_primary_group_that_wasnt_read_gives_no_answer()
    {
        _source.Users = [User(Ann, "ann", primaryGroup: Id(99))];

        await Assert.ThrowsAsync<DirectoryFeedUnreadableException>(() => _feed.SnapshotAsync(Scope, null, 10, TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task Everyone_means_every_person_but_krbtgt()
    {
        var (items, _) = await SnapshotAsync(new DirectoryFeedScope("homeport", true, ["everyone"], []));

        Assert.Equal([Ann, Bob, Cy], items.Where(item => item.Type == DirectoryFeedTypes.User).Select(item => item.Id).Order());
        Assert.DoesNotContain(items, item => item.Type == DirectoryFeedTypes.Group);
    }

    [Fact]
    public async Task A_snapshot_pages_in_a_stable_order_with_one_cursor_and_nothing_twice()
    {
        var whole = await SnapshotAsync();
        var first = await _feed.SnapshotAsync(Scope, null, 2, TestContext.Current.CancellationToken);
        var paged = await SnapshotAsync(limit: 2);

        Assert.NotNull(first.Page?.Next);
        Assert.Equal(whole.Items.Select(item => item.Id), paged.Items.Select(item => item.Id));
        Assert.Equal(paged.Items.Count, paged.Items.Select(item => item.Id).Distinct().Count());
        Assert.Equal(whole.Cursor, paged.Cursor);
        Assert.Equal(whole.Cursor, first.Page!.Cursor);
    }

    [Fact]
    public async Task Nothing_changed_means_no_items_and_the_same_cursor_works_again()
    {
        var (_, cursor) = await SnapshotAsync();
        _time.Advance(TimeSpan.FromSeconds(30));

        var none = await ChangesAsync(cursor);
        var again = await ChangesAsync(cursor);

        Assert.Empty(none.Page!.Items);
        Assert.False(none.Page.More);
        Assert.Empty(again.Page!.Items);
    }

    [Fact]
    public async Task Disabling_and_locking_someone_show_up_as_their_own_items_with_the_new_state()
    {
        var (_, cursor) = await SnapshotAsync();
        _source.Users = [User(Ann, "ann", enabled: false), User(Bob, "bob", locked: true), User(Cy, "cy"), User(Krbtgt, "krbtgt")];
        _time.Advance(TimeSpan.FromSeconds(11));

        var changes = await ChangesAsync(cursor);

        var items = changes.Page!.Items.ToDictionary(item => item.Id);
        Assert.Equal(2, items.Count);
        Assert.False(items[Ann].Enabled);
        Assert.True(items[Bob].Locked);
        Assert.Equal(_time.GetUtcNow(), items[Ann].ChangedAt);
        // The cursor moved on: asking from it gives nothing more.
        _time.Advance(TimeSpan.FromSeconds(11));
        Assert.Empty((await ChangesAsync(changes.Page.Cursor)).Page!.Items);
    }

    [Fact]
    public async Task After_a_committed_change_the_next_call_reads_again_without_waiting()
    {
        var (_, cursor) = await SnapshotAsync();
        var reads = _source.UserReads;
        _source.Users = [User(Ann, "ann", enabled: false), .. _source.Users.Skip(1)];
        Assert.Empty((await ChangesAsync(cursor)).Page!.Items);

        _feed.Expire();

        var changed = Assert.Single((await ChangesAsync(cursor)).Page!.Items);
        Assert.Equal(Ann, changed.Id);
        Assert.False(changed.Enabled);
        Assert.Equal(reads + 1, _source.UserReads);
        await ChangesAsync(cursor);
        Assert.Equal(reads + 1, _source.UserReads);
    }

    [Fact]
    public async Task A_change_committed_while_a_read_runs_leaves_that_read_expired()
    {
        var (_, cursor) = await SnapshotAsync();
        _time.Advance(DirectoryFeed.MinimumReadInterval);
        // The read gets the old state, and the change commits before it finishes.
        _source.OnRead = () => _feed.Expire();
        await ChangesAsync(cursor);
        _source.OnRead = null;
        _source.Users = [User(Ann, "ann", enabled: false), .. _source.Users.Skip(1)];

        Assert.Single((await ChangesAsync(cursor)).Page!.Items);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task The_router_expires_the_feed_after_a_change_even_one_that_fails(bool fails)
    {
        var (_, cursor) = await SnapshotAsync();
        _source.Users = [User(Ann, "ann", enabled: false), .. _source.Users.Skip(1)];
        using var writes = new DirectoryWriteLock();
        var router = new BrokerOperationRouter(
            [new FakeChange(fails), new PingOperation(_time)], writes, _time, NullLogger<BrokerOperationRouter>.Instance, _feed);
        BrokerRequest Request(string operation) => new(Guid.NewGuid(), operation, _time.GetUtcNow(), _time.GetUtcNow().AddMinutes(1));

        await router.HandleAsync(Request(BrokerOperations.Ping), TestContext.Current.CancellationToken);
        Assert.Empty((await ChangesAsync(cursor)).Page!.Items);

        var call = router.HandleAsync(Request(FakeChange.OperationName), TestContext.Current.CancellationToken);
        if (fails)
        {
            await Assert.ThrowsAsync<InvalidOperationException>(() => call);
        }
        else
        {
            await call;
        }

        Assert.Single((await ChangesAsync(cursor)).Page!.Items);
    }

    private sealed class FakeChange(bool fails) : IDirectoryWriteOperation
    {
        public const string OperationName = "test.change";

        public string Name => OperationName;

        public Task<BrokerResponse> HandleAsync(BrokerRequest request, CancellationToken cancellationToken) =>
            fails ? throw new InvalidOperationException("It failed part way.") : Task.FromResult(BrokerResponse.Ok(request.Id, "done"));
    }

    [Fact]
    public async Task The_directory_is_read_at_most_every_ten_seconds()
    {
        var (_, cursor) = await SnapshotAsync();
        var reads = _source.UserReads;
        _source.Users = [User(Ann, "ann", enabled: false), .. _source.Users.Skip(1)];

        var tooSoon = await ChangesAsync(cursor);
        _time.Advance(DirectoryFeed.MinimumReadInterval);
        var later = await ChangesAsync(cursor);

        Assert.Equal(reads, _source.UserReads - 1);
        Assert.Empty(tooSoon.Page!.Items);
        Assert.Single(later.Page!.Items);
    }

    [Fact]
    public async Task Leaving_the_scope_and_deleting_are_removals_with_their_reasons()
    {
        var (_, cursor) = await SnapshotAsync();
        // Bob leaves Kids (still exists, no longer in scope); Ann is deleted for good, with her group memberships.
        _source.Users = [User(Bob, "bob"), User(Cy, "cy"), User(Krbtgt, "krbtgt")];
        _source.Groups =
        [
            new(Family, "Family", "CN=Family,DC=example,DC=test", [Kids], Sid(Family)),
            new(Kids, "Kids", "CN=Kids,DC=example,DC=test", [], Sid(Kids)),
            new(Staff, "Staff", "CN=Staff,DC=example,DC=test", [Cy], Sid(Staff)),
            new(Admins, "Admins", "CN=Admins,DC=example,DC=test", [Cy], Sid(Admins)),
            new(DomainUsers, "Domain Users", "CN=Domain Users,DC=example,DC=test", [], Sid(DomainUsers)),
        ];
        _time.Advance(TimeSpan.FromSeconds(11));

        var changes = await ChangesAsync(cursor);

        var removals = changes.Page!.Items.Where(item => item.Deleted).ToDictionary(item => item.Id);
        Assert.Equal(DirectoryFeedReasons.Deleted, removals[Ann].Reason);
        Assert.Equal(DirectoryFeedReasons.OutOfScope, removals[Bob].Reason);
        Assert.All(removals.Values, item => Assert.Null(item.Username));
        // The groups that changed come as upserts.
        Assert.Contains(changes.Page.Items, item => item.Id == Family && item.MemberGroups!.SequenceEqual([Kids]) && item.Members!.Count == 0);
    }

    [Fact]
    public async Task A_cursor_that_is_made_up_old_or_from_another_arrangement_needs_a_snapshot()
    {
        var (_, cursor) = await SnapshotAsync();
        var other = Scope with { GroupFilter = ["Family"] };

        Assert.Equal(DirectoryFeedErrorCodes.ResyncRequired, (await ChangesAsync("nonsense")).ErrorCode);
        Assert.Equal(DirectoryFeedErrorCodes.ResyncRequired, (await ChangesAsync("c1.0000.5")).ErrorCode);
        Assert.Equal(DirectoryFeedErrorCodes.ResyncRequired, (await ChangesAsync(cursor + "9")).ErrorCode);
        // A changed filter ends every cursor made before it, and so does a changed list of who may sign in.
        Assert.Equal(DirectoryFeedErrorCodes.FilterChanged, (await ChangesAsync(cursor, other)).ErrorCode);
        Assert.Equal(DirectoryFeedErrorCodes.ResyncRequired, (await ChangesAsync(cursor)).ErrorCode);
        Assert.Equal(DirectoryFeedErrorCodes.ResyncRequired, (await _feed.SnapshotAsync(Scope, "s1.0000.0." + Family.ToString("D"), 10, TestContext.Current.CancellationToken)).ErrorCode);
    }

    [Fact]
    public async Task A_cursor_older_than_the_log_needs_a_snapshot()
    {
        var (_, cursor) = await SnapshotAsync();
        _source.Users = [User(Ann, "ann", enabled: false), .. _source.Users.Skip(1)];
        _time.Advance(TimeSpan.FromSeconds(11));
        var flip = await ChangesAsync(cursor);
        _time.Advance(DirectoryFeed.LogRetention + TimeSpan.FromMinutes(1));
        // The next read finds nothing new and drops the day-old entry.
        var stale = await ChangesAsync(flip.Page!.Cursor);
        var tooOld = await ChangesAsync(cursor);

        Assert.True(stale.Page is not null);
        Assert.Equal(DirectoryFeedErrorCodes.ResyncRequired, tooOld.ErrorCode);
    }

    [Fact]
    public async Task Whatever_cant_be_read_completely_gives_no_answer_never_a_short_list()
    {
        _source.Failure = new DirectoryFeedUnreadableException("cut short");
        await Assert.ThrowsAsync<DirectoryFeedUnreadableException>(() => _feed.SnapshotAsync(Scope, null, 10, TestContext.Current.CancellationToken));

        _source.Failure = new InvalidOperationException("The server is not operational.");
        _time.Advance(TimeSpan.FromSeconds(11));
        await Assert.ThrowsAsync<DirectoryFeedUnreadableException>(() => _feed.SnapshotAsync(Scope, null, 10, TestContext.Current.CancellationToken));

        // A group that says who may use the app and can't be found isn't "nobody".
        _source.Failure = null;
        _time.Advance(TimeSpan.FromSeconds(11));
        await Assert.ThrowsAsync<DirectoryFeedGroupUnresolvedException>(() => _feed.SnapshotAsync(Scope with { AllowedGroups = ["Nonexistent"] }, null, 10, TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task Two_groups_with_the_same_name_are_never_guessed_between()
    {
        _source.Groups = [.. _source.Groups, new FeedSourceGroup(Id(20), "family", "CN=family,OU=Other,DC=example,DC=test", [Cy], Sid(Id(20)))];

        await Assert.ThrowsAsync<DirectoryFeedGroupUnresolvedException>(() => _feed.SnapshotAsync(Scope, null, 10, TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task A_listed_group_that_was_renamed_gives_no_answer_rather_than_reading_as_removed()
    {
        var (_, cursor) = await SnapshotAsync();
        var before = _source.Groups;
        _source.Groups = [.. before.Select(group => group.Id == Admins ? group with { Name = "Bosses", DistinguishedName = "CN=Bosses,DC=example,DC=test" } : group)];
        _time.Advance(TimeSpan.FromSeconds(11));

        await Assert.ThrowsAsync<DirectoryFeedGroupUnresolvedException>(() => ChangesAsync(cursor));
        var reads = _source.UserReads;
        // Within the interval the answer is the same, without reading again.
        await Assert.ThrowsAsync<DirectoryFeedGroupUnresolvedException>(() => ChangesAsync(cursor));
        Assert.Equal(reads, _source.UserReads);

        // Put right, the same cursor goes on, and nothing was ever removed.
        _source.Groups = before;
        _time.Advance(TimeSpan.FromSeconds(11));
        Assert.Empty((await ChangesAsync(cursor)).Page!.Items);
    }

    [Fact]
    public async Task A_resync_says_when_the_apps_settings_changed_even_after_a_restart()
    {
        var (_, cursor) = await SnapshotAsync();
        var first = await _feed.SnapshotAsync(Scope, null, 1, TestContext.Current.CancellationToken);
        var other = Scope with { GroupFilter = ["Family"] };
        var restarted = new DirectoryFeed(_source, _time, NullLogger<DirectoryFeed>.Instance);

        Assert.Equal(DirectoryFeedErrorCodes.ResyncRequired, (await restarted.ChangesAsync(Scope, cursor, 10, TestContext.Current.CancellationToken)).ErrorCode);
        Assert.Equal(DirectoryFeedErrorCodes.FilterChanged, (await restarted.ChangesAsync(other, cursor, 10, TestContext.Current.CancellationToken)).ErrorCode);
        Assert.Equal(DirectoryFeedErrorCodes.FilterChanged, (await _feed.SnapshotAsync(other, first.Page!.Next, 1, TestContext.Current.CancellationToken)).ErrorCode);
    }

    [Fact]
    public async Task A_page_whose_cursor_the_log_no_longer_reaches_needs_a_new_snapshot()
    {
        var first = await _feed.SnapshotAsync(Scope, null, 1, TestContext.Current.CancellationToken);
        _source.Users = [User(Ann, "ann", enabled: false), .. _source.Users.Skip(1)];
        _time.Advance(TimeSpan.FromSeconds(11));
        await SnapshotAsync();
        _time.Advance(DirectoryFeed.LogRetention + TimeSpan.FromMinutes(1));

        var next = await _feed.SnapshotAsync(Scope, first.Page!.Next, 1, TestContext.Current.CancellationToken);

        Assert.Equal(DirectoryFeedErrorCodes.ResyncRequired, next.ErrorCode);
    }

    [Fact]
    public async Task Totals_count_what_the_app_sees_and_disabled_people_stay_while_app_accounts_dont()
    {
        _source.Users = [User(Ann, "ann", enabled: false), User(Bob, "bob") with { AppAccount = true }, User(Cy, "cy"), User(Krbtgt, "krbtgt")];

        var page = (await _feed.SnapshotAsync(new DirectoryFeedScope("homeport", true, ["everyone"], ["Family"]), null, 1, TestContext.Current.CancellationToken)).Page!;
        var (items, _) = await SnapshotAsync(new DirectoryFeedScope("homeport", true, ["everyone"], ["Family"]));

        Assert.Equal(new DirectoryFeedTotals(2, 2), page.Totals);
        Assert.False(Assert.Single(items, item => item.Id == Ann).Enabled);
        Assert.DoesNotContain(items, item => item.Id == Bob);
        Assert.Null((await ChangesAsync(page.Cursor, new DirectoryFeedScope("homeport", true, ["everyone"], ["Family"]))).Page!.Totals);
    }

    [Fact]
    public async Task The_built_in_administrator_and_guest_are_left_out_by_their_sids_never_by_name()
    {
        _source.Users =
        [
            User(Ann, "renamed-admin") with { Sid = "S-1-5-21-1-2-3-500" },
            User(Bob, "renamed-guest") with { Sid = "S-1-5-21-1-2-3-501" },
            User(Cy, "Administrator"),
        ];

        var (items, _) = await SnapshotAsync(new DirectoryFeedScope("homeport", true, ["everyone"], ["Family"]));

        Assert.Equal([Cy], items.Where(item => item.Type == DirectoryFeedTypes.User).Select(item => item.Id));
        // Nor through a group they're in.
        var family = Assert.Single(items, item => item.Id == Family);
        Assert.DoesNotContain(Ann, family.Members!);
    }

    [Theory]
    [InlineData("c1.0123456789abcdef.5")]
    [InlineData("c1.0123456789abcdef.0")]
    public async Task A_cursor_from_before_the_upgrade_is_told_the_filter_changed(string cursor) =>
        Assert.Equal(DirectoryFeedErrorCodes.FilterChanged, (await ChangesAsync(cursor)).ErrorCode);

    [Fact]
    public async Task Settings_names_the_app_and_group_that_dont_resolve_until_they_do()
    {
        var client = new OidcClient { ClientId = "homeport", Name = "HomePort", DirectoryFeed = true, AllowedGroups = ["Family"], GroupClaimFilter = ["Bosses"] };
        var scope = DirectoryFeedScope.For(client);
        Assert.Empty(_feed.Unresolved([client]));

        await Assert.ThrowsAsync<DirectoryFeedGroupUnresolvedException>(() => _feed.SnapshotAsync(scope, null, 10, TestContext.Current.CancellationToken));

        var notice = new DirectoryFeedNotice(_feed, new FixedPolicy(new OidcClientsPolicy { Clients = [client] }));
        Assert.Contains("HomePort", notice.Warning, StringComparison.Ordinal);
        Assert.Contains("Bosses", notice.Warning, StringComparison.Ordinal);
        Assert.Equal("homeport", Assert.Single(((ISettingsNotice)notice).Rows).Value);

        _source.Groups = [.. _source.Groups, new FeedSourceGroup(Id(30), "Bosses", "CN=Bosses,DC=example,DC=test", [], Sid(Id(30)))];
        _time.Advance(TimeSpan.FromSeconds(11));
        await SnapshotAsync(scope);
        Assert.Null(notice.Warning);
    }

    [Fact]
    public async Task An_app_account_record_that_goes_bad_halfway_through_a_read_removes_nobody()
    {
        var file = new InMemoryPolicyFile($$"""{ "AppAccounts": { "Ou": "{{Id(40):D}}" } }""");
        var document = new BrokerPolicyDocument(file);
        var records = new AppAccountRecords(document);
        var source = new FakeSource { Groups = _source.Groups };
        var feed = new DirectoryFeed(source, _time, NullLogger<DirectoryFeed>.Instance);
        source.Users = [User(Ann, "ann"), User(Bob, "bob"), User(Cy, "cy")];
        var first = (await feed.SnapshotAsync(Scope, null, 100, TestContext.Current.CancellationToken)).Page!;

        // As the AD reader does it: the record is read once, then asked about each account, while a hand edit spoils it.
        var isApp = records.ForOnePass(_ => "OU=SHIP Apps,DC=example,DC=test")!;
        var people = source.Users.Select((user, index) =>
        {
            if (index == 1)
            {
                document.Apply(JsonNode.Parse("""{ "AppAccounts": { "Ou": "not a guid" } }""")!.AsObject(), null);
                Assert.True(records.IsAppAccount("CN=bob,DC=example,DC=test", [], _ => null));
            }

            return user with { AppAccount = isApp($"CN={user.SamAccountName},DC=example,DC=test", []) };
        }).ToList();
        source.Users = people;
        _time.Advance(TimeSpan.FromSeconds(11));

        Assert.Empty((await feed.ChangesAsync(Scope, first.Cursor, 100, TestContext.Current.CancellationToken)).Page!.Items);
        // The next read finds it unreadable and is refused.
        Assert.Null(records.ForOnePass(_ => null));
    }

    private sealed class FixedPolicy(OidcClientsPolicy value) : IOptionsMonitor<OidcClientsPolicy>
    {
        public OidcClientsPolicy CurrentValue => value;

        public OidcClientsPolicy Get(string? name) => value;

        public IDisposable? OnChange(Action<OidcClientsPolicy, string?> listener) => null;
    }

    [Fact]
    public async Task Non_person_accounts_carry_a_kind_and_an_admins_choice_goes_out_as_a_change()
    {
        var kinds = new PersonKinds(new InMemoryPersonKindStore());
        var feed = new DirectoryFeed(_source, _time, NullLogger<DirectoryFeed>.Instance, kinds);
        _source.Users = [User(Ann, "ann"), User(Bob, "bob") with { ServicePrincipal = true }, User(Cy, "cy")];
        var everyone = new DirectoryFeedScope("homeport", true, [], []);

        var snapshot = await feed.SnapshotAsync(everyone, null, 100, TestContext.Current.CancellationToken);
        kinds.SetChoice(Ann, false);
        kinds.SetChoice(Bob, true);
        feed.Expire();
        var changed = await feed.ChangesAsync(everyone, snapshot.Page!.Cursor, 100, TestContext.Current.CancellationToken);
        kinds.SetChoice(Ann, null);
        feed.Expire();
        var back = await feed.ChangesAsync(everyone, changed.Page!.Cursor, 100, TestContext.Current.CancellationToken);

        var users = snapshot.Page.Items.Where(item => item.Type == DirectoryFeedTypes.User).ToDictionary(item => item.Id);
        Assert.Null(users[Ann].Kind);
        Assert.Equal(DirectoryFeedKinds.Service, users[Bob].Kind);
        Assert.Null(users[Cy].Kind);
        Assert.Equal([(Ann, DirectoryFeedKinds.Service), (Bob, (string?)null)], changed.Page.Items.Select(item => (item.Id, item.Kind)).Order());
        Assert.Equal([(Ann, (string?)null)], back.Page!.Items.Select(item => (item.Id, item.Kind)));
    }

    [Fact]
    public async Task A_kind_or_rules_change_never_asks_for_a_resync_and_sends_only_the_users_whose_kind_changed()
    {
        var mail = new MutableMail();
        var kinds = new PersonKinds(new InMemoryPersonKindStore(), mail);
        var feed = new DirectoryFeed(_source, _time, NullLogger<DirectoryFeed>.Instance, kinds);
        _source.Users = [User(Ann, "ann"), User(Bob, "bob"), User(Cy, "cy")];
        var everyone = new DirectoryFeedScope("homeport", true, [], []);
        var snapshot = await feed.SnapshotAsync(everyone, null, 100, TestContext.Current.CancellationToken);

        // An admin's switch.
        kinds.SetChoice(Ann, false);
        feed.Expire();
        var switched = await feed.ChangesAsync(everyone, snapshot.Page!.Cursor, 100, TestContext.Current.CancellationToken);

        // The rules change: the mail account moves from nobody to bob, then to cy.
        mail.Value = new Ship.Broker.Core.Mail.MailPolicy { Username = "bob" };
        feed.Expire();
        var toBob = await feed.ChangesAsync(everyone, switched.Page!.Cursor, 100, TestContext.Current.CancellationToken);
        mail.Value = new Ship.Broker.Core.Mail.MailPolicy { Username = "EXAMPLE\\cy" };
        feed.Expire();
        var toCy = await feed.ChangesAsync(everyone, toBob.Page!.Cursor, 100, TestContext.Current.CancellationToken);

        // The first cursor still works too: nothing was reset.
        var fromStart = await feed.ChangesAsync(everyone, snapshot.Page.Cursor, 100, TestContext.Current.CancellationToken);

        Assert.All(new[] { switched, toBob, toCy, fromStart }, outcome => Assert.Null(outcome.ErrorCode));
        Assert.Equal([(Ann, DirectoryFeedKinds.Service)], switched.Page.Items.Select(item => (item.Id, item.Kind)));
        Assert.Equal([(Bob, DirectoryFeedKinds.Service)], toBob.Page!.Items.Select(item => (item.Id, item.Kind)));
        Assert.Equal([(Bob, (string?)null), (Cy, DirectoryFeedKinds.Service)], toCy.Page!.Items.Select(item => (item.Id, item.Kind)).Order());
        Assert.All(fromStart.Page!.Items, item => Assert.False(item.Deleted));
    }

    private sealed class MutableMail : IOptionsMonitor<Ship.Broker.Core.Mail.MailPolicy>
    {
        public Ship.Broker.Core.Mail.MailPolicy Value { get; set; } = new();

        public Ship.Broker.Core.Mail.MailPolicy CurrentValue => Value;

        public Ship.Broker.Core.Mail.MailPolicy Get(string? name) => Value;

        public IDisposable? OnChange(Action<Ship.Broker.Core.Mail.MailPolicy, string?> listener) => null;
    }

    private sealed class FakeSource : IDirectoryFeedSource
    {
        public IReadOnlyList<FeedSourceUser> Users { get; set; } = [];

        public IReadOnlyList<FeedSourceGroup> Groups { get; set; } = [];

        public Action? OnRead { get; set; }

        public Exception? Failure { get; set; }

        public int UserReads { get; private set; }

        public Task<IReadOnlyList<FeedSourceUser>> ReadUsersAsync(CancellationToken cancellationToken)
        {
            UserReads++;
            OnRead?.Invoke();
            return Failure is { } failure ? throw failure : Task.FromResult(Users);
        }

        public Task<IReadOnlyList<FeedSourceGroup>> ReadGroupsAsync(CancellationToken cancellationToken) =>
            Failure is { } failure ? throw failure : Task.FromResult(Groups);
    }
}
