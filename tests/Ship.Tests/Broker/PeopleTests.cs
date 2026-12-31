using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Testing;
using Microsoft.Extensions.Time.Testing;
using Ship.Broker.Core;
using Ship.Broker.Core.People;
using Ship.Channel;

namespace Ship.Tests.Broker;

public class PeopleTests
{
    private readonly FakeTimeProvider _time = TestBroker.Clock();
    private readonly FakeDirectory _directory = new();
    private readonly FakeLogCollector _logs = new();
    private readonly Dictionary<string, string?> _policy = new() { ["People:Enabled"] = "true" };
    private IBrokerRequestHandler? _broker;

    private IBrokerRequestHandler Broker => _broker ??= TestBroker.Create(_directory, _time, policy: _policy, logs: _logs);

    private Task<BrokerResponse> SendAsync(string operation, object payload) => Broker.SendAsync(_time, operation, payload);

    private async Task<PeopleSearchResult> SearchAsync(string query, int page = 0, int pageSize = PeopleSearchRequest.DefaultPageSize)
    {
        var response = await SendAsync(PeopleOperations.Search, new PeopleSearchRequest(await Broker.SignInAsync(_time), query, page, pageSize));
        Assert.True(response.Success, response.ErrorMessage);
        return response.PayloadAs<PeopleSearchResult>()!;
    }

    private async Task<BrokerResponse> GetAsync(PersonEntry person) =>
        await SendAsync(PeopleOperations.Get, new PersonRequest(await Broker.SignInAsync(_time), person.Id));

    private static List<string> Names(IEnumerable<PersonCard> people) => [.. people.Select(person => person.Name)];

    [Fact]
    public async Task People_search_is_off_until_the_policy_turns_it_on()
    {
        _policy.Remove("People:Enabled");
        var session = await Broker.SignInAsync(_time);

        var options = (await SendAsync(PeopleOperations.Options, session)).PayloadAs<PeopleOptions>()!;

        Assert.False(options.Enabled);
        Assert.Equal(PeopleErrorCodes.Disabled, (await SendAsync(PeopleOperations.Search, new PeopleSearchRequest(session, "alan"))).ErrorCode);
        Assert.Equal(PeopleErrorCodes.Disabled, (await SendAsync(PeopleOperations.Get, new PersonRequest(session, FakeDirectory.Alan.Id))).ErrorCode);
        Assert.Equal(PeopleErrorCodes.Disabled, (await SendAsync(PeopleOperations.Photo, new PersonPhotoRequest(session, FakeDirectory.Alan.Id))).ErrorCode);
        Assert.Empty(_directory.PeopleCalls);
        Assert.Contains(_logs.GetSnapshot(), log => log.Id.Id == 9003);
    }

    [Fact]
    public async Task Every_people_operation_needs_a_signed_in_user()
    {
        var forged = new SessionRequest("t1.forged.ticket", TestBroker.PortalSession);

        Assert.Equal(BrokerErrorCodes.InvalidSession, (await SendAsync(PeopleOperations.Options, forged)).ErrorCode);
        Assert.Equal(BrokerErrorCodes.InvalidSession, (await SendAsync(PeopleOperations.Search, new PeopleSearchRequest(forged, "alan"))).ErrorCode);
        Assert.Equal(BrokerErrorCodes.InvalidSession, (await SendAsync(PeopleOperations.Get, new PersonRequest(forged, FakeDirectory.Alan.Id))).ErrorCode);
        Assert.Equal(BrokerErrorCodes.InvalidSession, (await SendAsync(PeopleOperations.Photo, new PersonPhotoRequest(forged, FakeDirectory.Alan.Id))).ErrorCode);
        Assert.Empty(_directory.PeopleCalls);
    }

    [Fact]
    public async Task Searches_run_as_the_signed_in_user_and_match_every_word()
    {
        var result = await SearchAsync("  engineer  IT ");

        Assert.Equal(["Alan Turing", "Katherine Johnson"], Names(result.People));
        Assert.Equal("search by jordan.langley", Assert.Single(_directory.PeopleCalls));
        Assert.Equal(["engineer", "IT"], _directory.LastPeopleQuery!.Words);
    }

    [Fact]
    public async Task The_search_text_is_escaped_so_it_cant_change_the_filter_or_add_wildcards()
    {
        await SearchAsync("*)(objectClass=*");
        var filter = _directory.LastPeopleQuery!.LdapFilter;

        Assert.Contains(@"(displayName=*\2a\29\28objectClass=\2a*)", filter, StringComparison.Ordinal);
        Assert.DoesNotContain("*)(objectClass=*", filter, StringComparison.Ordinal);
        Assert.StartsWith("(&(&(objectCategory=person)(objectClass=user)(!(isCriticalSystemObject=TRUE))", filter, StringComparison.Ordinal);

        await SearchAsync(@"a\b**");
        Assert.Contains(@"(mail=*a\5cb\2a\2a*)", _directory.LastPeopleQuery!.LdapFilter, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Only_the_policys_search_attributes_go_into_the_filter()
    {
        _policy["People:SearchAttributes:0"] = "sn";
        _policy["People:SearchAttributes:1"] = "memberOf";
        _policy["People:SearchAttributes:2"] = "department";
        var injection = new Dictionary<string, string?>(_policy) { ["People:SearchAttributes:1"] = "mail)(objectClass=*" };
        var injected = TestBroker.Create(_directory, _time, policy: injection);

        await TestBroker.RefusedForBrokenRulesAsync(async () => await injected.SendAsync(_time, PeopleOperations.Search,
            new PeopleSearchRequest(await injected.SignInAsync(_time), "turing", 0, PeopleSearchRequest.DefaultPageSize)));
        Assert.Null(_directory.LastPeopleQuery);
        await SearchAsync("turing");

        var query = _directory.LastPeopleQuery!;
        Assert.Equal(["sn", "department"], query.SearchAttributes);
        Assert.EndsWith("(|(sn=*turing*)(department=*turing*)))", query.LdapFilter, StringComparison.Ordinal);
        Assert.DoesNotContain("displayName=", query.LdapFilter, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Only_allow_listed_attributes_are_read_or_returned()
    {
        _policy["People:ResultFields:0:Attribute"] = "title";
        _policy["People:ResultFields:0:Label"] = "Role";
        _policy["People:ResultFields:1:Attribute"] = "jpegPhoto";
        _policy["People:ResultFields:1:Label"] = "Photo bytes";
        _policy["People:DetailFields:0:Attribute"] = "mobile";
        _policy["People:DetailFields:0:Label"] = "Mobile phone";

        var card = Assert.Single((await SearchAsync("alan")).People);
        var details = (await GetAsync(FakeDirectory.Alan)).PayloadAs<PersonDetails>()!;

        Assert.Equal(["displayName", "name", "title"], _directory.LastPeopleQuery!.Attributes);
        Assert.Equal(["displayName", "name", "title", "mobile"], _directory.LastPersonLookup!.Attributes);
        var field = Assert.Single(card.Fields);
        Assert.Equal(("title", "Role", PersonFieldKind.Text, "Engineer"), (field.Attribute, field.Label, field.Kind, Assert.Single(field.Values)));
        var mobile = Assert.Single(details.Fields);
        Assert.Equal((PersonFieldKind.Phone, "+1 555 0204"), (mobile.Kind, Assert.Single(mobile.Values)));
        Assert.All(details.Managers.Concat(details.DirectReports).Append(details.Person), person => Assert.All(person.Fields, f => Assert.Equal("title", f.Attribute)));
    }

    [Fact]
    public async Task Disabled_accounts_are_left_out_unless_the_policy_allows_them()
    {
        Assert.DoesNotContain("Rita Retired", Names((await SearchAsync("engineer")).People));
        Assert.Contains(PeopleDirectoryText.NotDisabledFilter, _directory.LastPeopleQuery!.LdapFilter, StringComparison.Ordinal);

        // Even a directory that ignores the filter doesn't get them through.
        _directory.IgnorePeopleFilter = true;
        Assert.DoesNotContain("Rita Retired", Names((await SearchAsync("engineer")).People));
        Assert.Equal(PeopleErrorCodes.NotFound, (await GetAsync(FakeDirectory.Retired)).ErrorCode);
        Assert.DoesNotContain("Rita Retired", Names((await GetAsync(FakeDirectory.JordanPerson)).PayloadAs<PersonDetails>()!.DirectReports));
    }

    [Fact]
    public async Task Disabled_accounts_can_be_shown()
    {
        _policy["People:ExcludeDisabled"] = "false";

        Assert.Contains("Rita Retired", Names((await SearchAsync("engineer")).People));
        Assert.DoesNotContain("userAccountControl", _directory.LastPeopleQuery!.LdapFilter, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Members_of_excluded_groups_never_appear()
    {
        _policy["People:ExcludeGroups:0"] = FakeDirectory.ServiceAccountsGroup;

        var result = await SearchAsync("service");

        Assert.Empty(result.People);
        Assert.Contains($"(!(memberOf:1.2.840.113556.1.4.1941:={FakeDirectory.ServiceAccountsGroupDn}))", _directory.LastPeopleQuery!.LdapFilter, StringComparison.Ordinal);
        Assert.Equal(PeopleErrorCodes.NotFound, (await GetAsync(FakeDirectory.BackupService)).ErrorCode);
        Assert.Contains($"group {FakeDirectory.ServiceAccountsGroup} by jordan.langley", _directory.PeopleCalls);
    }

    [Fact]
    public async Task Excluding_a_group_also_hides_the_accounts_whose_primary_group_puts_them_in_it()
    {
        // AD leaves the primary group out of memberOf, so excluding Domain Users must not leave everyone visible.
        _policy["People:ExcludeGroups:0"] = "Domain Users";

        var result = await SearchAsync("engineer");

        Assert.Empty(result.People);
        Assert.Contains($"(!(primaryGroupID={FakeDirectory.DomainUsersRid}))", _directory.LastPeopleQuery!.LdapFilter, StringComparison.Ordinal);
        Assert.Equal(PeopleErrorCodes.NotFound, (await GetAsync(FakeDirectory.Alan)).ErrorCode);
        Assert.Contains($"primary groups of {FakeDirectory.DomainUsersGroupDn} by jordan.langley", _directory.PeopleCalls);
    }

    [Fact]
    public async Task An_excluded_group_whose_primary_members_cant_be_worked_out_stops_the_search()
    {
        _policy["People:ExcludeGroups:0"] = "Domain Users";
        _directory.PrimaryGroupIds.Remove(FakeDirectory.DomainUsersGroupDn);

        var response = await SendAsync(PeopleOperations.Search, new PeopleSearchRequest(await Broker.SignInAsync(_time), "engineer"));

        Assert.Equal(PeopleErrorCodes.Misconfigured, response.ErrorCode);
        Assert.Null(_directory.LastPeopleQuery);
        Assert.Contains(_logs.GetSnapshot(), log => log.Id.Id == 9006);
    }

    [Fact]
    public async Task An_excluded_group_that_cant_be_found_stops_the_search_instead_of_showing_its_members()
    {
        _policy["People:ExcludeGroups:0"] = "Servce Accounts";

        var response = await SendAsync(PeopleOperations.Search, new PeopleSearchRequest(await Broker.SignInAsync(_time), "service"));

        Assert.Equal(PeopleErrorCodes.Misconfigured, response.ErrorCode);
        Assert.Null(_directory.LastPeopleQuery);
        Assert.Contains(_logs.GetSnapshot(), log => log.Id.Id == 9004);
    }

    [Fact]
    public async Task Accounts_in_excluded_ous_never_appear_not_even_in_an_org_chart()
    {
        _policy["People:ExcludeOus:0"] = "OU=Service Accounts, DC=example, DC=test";
        _policy["People:ExcludeOus:1"] = "CN=Users,DC=example,DC=test";

        Assert.Empty((await SearchAsync("backup")).People);
        Assert.Equal(PeopleErrorCodes.NotFound, (await GetAsync(FakeDirectory.BackupService)).ErrorCode);
        // Jordan (in CN=Users) is Alan's manager, so Alan's chain stops before him rather than skip to Grace.
        var alan = (await GetAsync(FakeDirectory.Alan)).PayloadAs<PersonDetails>()!;
        Assert.Empty(alan.Managers);
    }

    [Fact]
    public async Task Only_people_inside_the_search_bases_are_found_or_shown()
    {
        _policy["People:SearchBases:0"] = FakeDirectory.StaffOu;
        _directory.IgnorePeopleFilter = true;

        Assert.Empty((await SearchAsync("jordan")).People);
        Assert.Equal([FakeDirectory.StaffOu], _directory.LastPeopleQuery!.SearchBases);
        Assert.Equal(PeopleErrorCodes.NotFound, (await GetAsync(FakeDirectory.JordanPerson)).ErrorCode);
        Assert.Equal(PeopleErrorCodes.NotFound, (await GetAsync(FakeDirectory.BackupService)).ErrorCode);
    }

    [Theory]
    [InlineData("")]
    [InlineData("   ")]
    [InlineData("a")]
    [InlineData("a b c")]
    public async Task Searches_shorter_than_the_minimum_are_refused_without_asking_the_directory(string query)
    {
        var response = await SendAsync(PeopleOperations.Search, new PeopleSearchRequest(await Broker.SignInAsync(_time), query));

        Assert.Equal(PeopleErrorCodes.QueryTooShort, response.ErrorCode);
        Assert.Null(_directory.LastPeopleQuery);
    }

    [Fact]
    public async Task The_minimum_query_length_comes_from_the_policy()
    {
        _policy["People:MinQueryLength"] = "4";
        var session = await Broker.SignInAsync(_time);

        Assert.Equal(4, (await SendAsync(PeopleOperations.Options, session)).PayloadAs<PeopleOptions>()!.MinQueryLength);
        Assert.Equal(PeopleErrorCodes.QueryTooShort, (await SendAsync(PeopleOperations.Search, new PeopleSearchRequest(session, "ada"))).ErrorCode);
        Assert.True((await SendAsync(PeopleOperations.Search, new PeopleSearchRequest(session, "byron"))).Success);
    }

    [Theory]
    [InlineData(-1, "alan")]
    [InlineData(0, "line\nbreak")]
    public async Task Malformed_searches_are_refused(int page, string query)
    {
        var response = await SendAsync(PeopleOperations.Search, new PeopleSearchRequest(await Broker.SignInAsync(_time), query, page));

        Assert.Equal(BrokerErrorCodes.InvalidRequest, response.ErrorCode);
        Assert.Empty(_directory.PeopleCalls);
    }

    [Fact]
    public async Task Results_are_sorted_paged_and_capped_at_the_result_limit()
    {
        _policy["People:MaxResults"] = "3";

        var first = await SearchAsync("example.test", page: 0, pageSize: 2);
        var second = await SearchAsync("example.test", page: 1, pageSize: 2);
        var beyond = await SearchAsync("example.test", page: 5, pageSize: 2);

        // The directory returns matches in no particular order; the limit applies to what it returned (Ada, Grace, Jordan, Alan).
        Assert.Equal(4, _directory.LastPeopleQuery!.SizeLimit);
        Assert.Equal(["Ada Byron", "Alan Turing"], Names(first.People));
        Assert.True(first.HasMore);
        Assert.True(first.Truncated);
        Assert.Equal(["Grace Hopper"], Names(second.People));
        Assert.False(second.HasMore);
        Assert.Empty(beyond.People);
    }

    [Fact]
    public async Task People_hidden_by_an_excluded_ou_dont_use_up_the_result_limit()
    {
        // Jordan (CN=Users) and Alan and Katherine (Staff) work in IT; with Staff excluded, Jordan and Dana are the only ones shown.
        _policy["People:MaxResults"] = "2";
        _policy["People:ExcludeOus:0"] = FakeDirectory.StaffOu;
        _directory.AddPerson(new PersonEntry(Guid.NewGuid(), "CN=Dana Scully,CN=Users,DC=example,DC=test", true, new Dictionary<string, IReadOnlyList<string>>
        {
            ["displayName"] = ["Dana Scully"],
            ["department"] = ["IT"],
        }));

        var result = await SearchAsync("IT");

        Assert.Equal(["Dana Scully", "Jordan Langley"], Names(result.People));
        Assert.False(result.Truncated);
    }

    [Fact]
    public async Task Direct_reports_hidden_by_an_excluded_ou_dont_use_up_the_report_limit()
    {
        // Ada has more hidden reports (in an excluded OU) than the limit, and one visible report after them.
        _policy["People:ExcludeOus:0"] = FakeDirectory.ServiceAccountsOu;
        for (var i = 0; i < PersonLookup.MaxDirectReports; i++)
        {
            _directory.AddPerson(new PersonEntry(Guid.NewGuid(), $"CN=Bot {i},{FakeDirectory.ServiceAccountsOu}", true, new Dictionary<string, IReadOnlyList<string>>
            {
                ["displayName"] = [$"Bot {i}"],
                ["manager"] = [FakeDirectory.Ada.DistinguishedName],
            }));
        }

        _directory.AddPerson(new PersonEntry(Guid.NewGuid(), $"CN=Dana Scully,{FakeDirectory.StaffOu}", true, new Dictionary<string, IReadOnlyList<string>>
        {
            ["displayName"] = ["Dana Scully"],
            ["manager"] = [FakeDirectory.Ada.DistinguishedName],
        }));

        var details = (await GetAsync(FakeDirectory.Ada)).PayloadAs<PersonDetails>()!;

        Assert.Equal(["Dana Scully", "Grace Hopper"], Names(details.DirectReports));
    }

    [Fact]
    public async Task Page_sizes_are_capped()
    {
        var result = await SearchAsync("example.test", pageSize: 5000);

        Assert.Equal(PeopleSearchRequest.MaxPageSize, result.PageSize);
        Assert.False(result.Truncated);
    }

    [Fact]
    public async Task A_card_shows_the_detail_fields_and_the_org_chart_up_to_the_top()
    {
        var response = await GetAsync(FakeDirectory.JordanPerson);

        Assert.True(response.Success, response.ErrorMessage);
        var jordan = response.PayloadAs<PersonDetails>()!;
        Assert.Equal("Jordan Langley", jordan.Person.Name);
        Assert.Equal(["Job title", "Department", "Company", "Email", "Phone", "Mobile phone"], jordan.Fields.Select(field => field.Label));
        Assert.Equal(PersonFieldKind.Email, jordan.Fields.Single(field => field.Attribute == "mail").Kind);
        Assert.Equal(["Grace Hopper", "Ada Byron"], Names(jordan.Managers));
        Assert.Equal(["Alan Turing", "Katherine Johnson"], Names(jordan.DirectReports));
        Assert.Equal($"get {FakeDirectory.JordanPerson.Id} by jordan.langley", Assert.Single(_directory.PeopleCalls));
        Assert.True(_directory.LastPersonLookup!.WithOrgChart);
    }

    [Fact]
    public async Task The_org_chart_can_be_turned_off()
    {
        _policy["People:ShowOrgChart"] = "false";

        var jordan = (await GetAsync(FakeDirectory.JordanPerson)).PayloadAs<PersonDetails>()!;

        Assert.Empty(jordan.Managers);
        Assert.Empty(jordan.DirectReports);
        Assert.False(_directory.LastPersonLookup!.WithOrgChart);
    }

    [Fact]
    public async Task A_manager_loop_ends_the_chain()
    {
        var loopA = new PersonEntry(Guid.NewGuid(), "CN=Loop A,OU=Staff,DC=example,DC=test", true, new Dictionary<string, IReadOnlyList<string>>
        {
            ["displayName"] = ["Loop A"],
            ["manager"] = ["CN=Loop B,OU=Staff,DC=example,DC=test"],
        });
        var loopB = new PersonEntry(Guid.NewGuid(), "CN=Loop B,OU=Staff,DC=example,DC=test", true, new Dictionary<string, IReadOnlyList<string>>
        {
            ["displayName"] = ["Loop B"],
            ["manager"] = ["CN=Loop A,OU=Staff,DC=example,DC=test"],
        });
        _directory.AddPerson(loopA);
        _directory.AddPerson(loopB);

        var details = (await GetAsync(loopA)).PayloadAs<PersonDetails>()!;

        Assert.Equal(["Loop B"], Names(details.Managers));
    }

    [Fact]
    public async Task Unknown_people_and_bad_ids_get_not_found_or_invalid_request()
    {
        var session = await Broker.SignInAsync(_time);

        Assert.Equal(PeopleErrorCodes.NotFound, (await SendAsync(PeopleOperations.Get, new PersonRequest(session, Guid.NewGuid()))).ErrorCode);
        Assert.Equal(BrokerErrorCodes.InvalidRequest, (await SendAsync(PeopleOperations.Get, new PersonRequest(session, Guid.Empty))).ErrorCode);
    }

    [Fact]
    public async Task Photos_come_from_the_directory_as_the_user_and_only_when_the_policy_shows_them()
    {
        var thumbnail = TestJpeg.Thumbnail();
        var photo = TestJpeg.Photo();
        _directory.PeoplePhotos[FakeDirectory.Alan.Id] = (thumbnail, photo);
        var session = await Broker.SignInAsync(_time);

        var small = (await SendAsync(PeopleOperations.Photo, new PersonPhotoRequest(session, FakeDirectory.Alan.Id))).PayloadAs<PersonPhoto>()!;
        var large = (await SendAsync(PeopleOperations.Photo, new PersonPhotoRequest(session, FakeDirectory.Alan.Id, Large: true))).PayloadAs<PersonPhoto>()!;
        var none = await SendAsync(PeopleOperations.Photo, new PersonPhotoRequest(session, FakeDirectory.Ada.Id));
        var hidden = await SendAsync(PeopleOperations.Photo, new PersonPhotoRequest(session, FakeDirectory.Retired.Id));

        Assert.Equal($"data:image/jpeg;base64,{Convert.ToBase64String(thumbnail)}", small.DataUrl);
        Assert.Equal($"data:image/jpeg;base64,{Convert.ToBase64String(photo)}", large.DataUrl);
        Assert.Equal(PeopleErrorCodes.NotFound, none.ErrorCode);
        Assert.Equal(PeopleErrorCodes.NotFound, hidden.ErrorCode);
        Assert.All(_directory.PeopleCalls, call => Assert.EndsWith("by jordan.langley", call, StringComparison.Ordinal));
    }

    [Fact]
    public async Task Photos_can_be_turned_off()
    {
        _policy["People:ShowPhotos"] = "false";
        _directory.PeoplePhotos[FakeDirectory.Alan.Id] = (TestJpeg.Thumbnail(), null);

        var response = await SendAsync(PeopleOperations.Photo, new PersonPhotoRequest(await Broker.SignInAsync(_time), FakeDirectory.Alan.Id));

        Assert.Equal(PeopleErrorCodes.NotFound, response.ErrorCode);
        Assert.DoesNotContain(_directory.PeopleCalls, call => call.StartsWith("photo", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Searches_and_card_views_are_audited_without_the_search_text_or_any_values()
    {
        await SearchAsync("katherine");
        await GetAsync(FakeDirectory.Katherine);

        var logs = _logs.GetSnapshot();
        var search = Assert.Single(logs, log => log.Id.Id == 9001);
        var view = Assert.Single(logs, log => log.Id.Id == 9002);
        Assert.Equal(LogLevel.Debug, search.Level);
        Assert.Equal(LogLevel.Information, view.Level);
        Assert.Contains("jordan.langley", search.Message, StringComparison.Ordinal);
        Assert.Contains("1 found", search.Message, StringComparison.Ordinal);
        Assert.Contains(FakeDirectory.Katherine.Id.ToString(), view.Message, StringComparison.Ordinal);
        Assert.All(logs, log =>
        {
            Assert.DoesNotContain("atherine", log.Message, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("555", log.Message, StringComparison.Ordinal);
        });
    }

    [Fact]
    public async Task Configured_field_lists_replace_the_defaults_and_can_be_empty()
    {
        _policy["People:ResultFields"] = BrokerPolicy.EmptyList;
        _policy["People:DetailFields:0:Attribute"] = "department";
        _policy["People:DetailFields:0:Label"] = "Team";

        var card = Assert.Single((await SearchAsync("alan")).People);
        var details = (await GetAsync(FakeDirectory.Alan)).PayloadAs<PersonDetails>()!;

        Assert.Empty(card.Fields);
        Assert.Equal("Team", Assert.Single(details.Fields).Label);
    }
}
