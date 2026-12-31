using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Time.Testing;
using Ship.Broker.Core;
using Ship.Broker.Core.DirectoryText;
using Ship.Broker.Core.Registration;
using Ship.Channel;

namespace Ship.Tests.Broker;

public class RegistrationTests
{
    private const string Ou = "OU=Registered,DC=example,DC=test";
    private const string GoodPassword = "Str0ng-Passw0rd!";

    private static readonly RegistrationRequest Ann = new(
        " Ann ", "b.", "Smith", "ann@personal.example", "(555) 123-4567", "123  Pine St", "Springfield", "il", "62701", "us", GoodPassword);

    private readonly FakeTimeProvider _time = TestBroker.Clock();
    private readonly FakeDirectory _directory = new();
    private readonly Dictionary<string, string?> _policy = new()
    {
        ["Registration:Enabled"] = "true",
        ["Registration:CreateIn"] = Ou,
        ["Registration:UpnSuffix"] = "example.test",
    };

    private IBrokerRequestHandler? _broker;

    private IBrokerRequestHandler Broker => _broker ??= TestBroker.Create(_directory, _time, policy: _policy);

    private Task<BrokerResponse> SendAsync(string operation, object? payload) => Broker.SendAsync(_time, operation, payload);

    private Task<BrokerResponse> RegisterAsync(RegistrationRequest request) => SendAsync(RegistrationOperations.Register, request);

    [Fact]
    public async Task Settings_report_registration_off_unless_it_is_enabled_and_configured()
    {
        async Task<RegistrationSettings?> SettingsWith(Dictionary<string, string?> policy) =>
            (await TestBroker.Create(_directory, _time, policy: policy).SendAsync(_time, RegistrationOperations.GetSettings, null)).PayloadAs<RegistrationSettings>();

        var off = await SettingsWith([]);
        // Half set up, the section breaks its rules and isn't used; to the sign-in page that's just registration off.
        var noOu = await SettingsWith(new(_policy) { ["Registration:CreateIn"] = "" });
        var on = await SettingsWith(new(_policy) { ["Registration:UpnSuffix"] = "@Example.TEST", ["Registration:RequireApproval"] = "true" });

        Assert.Equal(new RegistrationSettings(false, null, false), off);
        Assert.Equal(new RegistrationSettings(false, null, false), noOu);
        Assert.Equal(new RegistrationSettings(true, "example.test", true), on);
    }
    [Fact]
    public async Task Registration_turned_on_but_not_set_up_stays_hidden_and_never_stops_name_at_domain_sign_in()
    {
        var halfSetUp = new Dictionary<string, string?> { ["Registration:Enabled"] = "true" };
        var broker = TestBroker.Create(_directory, _time, policy: halfSetUp);

        var signIn = await broker.SendAsync(_time, BrokerOperations.SignInWithPassword,
            new PasswordSignInRequest("jordan.langley@example.test", FakeDirectory.Password, TestBroker.PortalSession));
        var settings = (await broker.SendAsync(_time, RegistrationOperations.GetSettings, null)).PayloadAs<RegistrationSettings>();

        Assert.True(signIn.Success, signIn.ErrorMessage);
        Assert.Equal(new RegistrationSettings(false, null, false), settings);

        // How the broker on a DC matches name@suffix: the refused section adds no suffix and doesn't throw.
        var refused = Monitor(halfSetUp);
        Assert.Throws<InvalidOperationException>(() => refused.CurrentValue);
        var suffixes = DirectorySuffixes.Known("example.test", refused, ["corp.example"]);
        Assert.Equal(["example.test", "corp.example"], suffixes);
        Assert.Equal("jordan.langley", LoginName.LookupKey("jordan.langley@corp.example", suffixes));
        Assert.Equal(["example.test", "reg.example", "corp.example"],
            DirectorySuffixes.Known("example.test", Monitor(new(_policy) { ["Registration:UpnSuffix"] = "@Reg.Example" }), ["corp.example"]));

        static IOptionsMonitor<RegistrationPolicy> Monitor(Dictionary<string, string?> policy) =>
            new ServiceCollection().AddShipBrokerCore(new ConfigurationBuilder().AddInMemoryCollection(policy).Build())
                .BuildServiceProvider().GetRequiredService<IOptionsMonitor<RegistrationPolicy>>();
    }

    [Fact]
    public async Task An_enabled_registered_account_can_sign_in_with_its_password_in_the_fake_directory()
    {
        Assert.True((await RegisterAsync(Ann)).Success);

        var signIn = await SendAsync(BrokerOperations.SignInWithPassword, new PasswordSignInRequest("ann.smith@example.test", GoodPassword, TestBroker.PortalSession));
        var wrong = await SendAsync(BrokerOperations.SignInWithPassword, new PasswordSignInRequest("ann.smith", FakeDirectory.Password, TestBroker.PortalSession));
        var profile = await SendAsync(BrokerOperations.GetMyProfile, new SessionRequest(signIn.PayloadAs<SignInResult>()!.Ticket, TestBroker.PortalSession));

        Assert.True(signIn.Success, signIn.ErrorMessage);
        var account = signIn.PayloadAs<SignInResult>()!.Account;
        Assert.Equal("ann.smith", account.SamAccountName);
        Assert.StartsWith("S-1-5-21-", account.Sid, StringComparison.Ordinal);
        Assert.NotEqual(FakeDirectory.Jordan.Sid, account.Sid);
        Assert.Equal(BrokerErrorCodes.InvalidCredentials, wrong.ErrorCode);
        Assert.True(profile.Success, profile.ErrorMessage);
    }

    [Theory]
    [InlineData(false, Ou, "example.test")]
    [InlineData(true, "", "example.test")]
    [InlineData(true, "Registered", "example.test")]
    [InlineData(true, Ou, "")]
    public async Task Nothing_is_created_when_registration_is_off_or_not_configured(bool enabled, string createIn, string upnSuffix)
    {
        _policy["Registration:Enabled"] = enabled.ToString();
        _policy["Registration:CreateIn"] = createIn;
        _policy["Registration:UpnSuffix"] = upnSuffix;

        if (enabled)
        {
            // Turned on without a usable OU and domain, the section breaks its rules and isn't used at all.
            await TestBroker.RefusedForBrokenRulesAsync(() => RegisterAsync(Ann));
        }
        else
        {
            Assert.Equal(RegistrationErrorCodes.Disabled, (await RegisterAsync(Ann)).ErrorCode);
        }

        Assert.Empty(_directory.CreateRequests);
    }

    [Fact]
    public async Task A_valid_registration_creates_an_enabled_user_with_generated_names_in_the_configured_ou()
    {
        var response = await RegisterAsync(Ann);

        Assert.True(response.Success, response.ErrorMessage);
        Assert.Equal(new RegistrationResult("ann.smith", "ann.smith@example.test", "Ann B. Smith", false), response.PayloadAs<RegistrationResult>());
        var account = Assert.Single(_directory.Registered.Values);
        Assert.True(account.Enabled);
        Assert.Equal(GoodPassword, account.Password);
        var user = account.User;
        Assert.Equal($"CN=Ann B. Smith,{Ou}", user.DistinguishedName);
        Assert.Equal("ann.smith@example.test", user.Names.Mail);
        Assert.Equal(("Ann", "B", "Smith"), (user.GivenName, user.Initials, user.Surname));
        Assert.Equal(("123 Pine St", "Springfield", "IL", "62701"), (user.StreetAddress, user.City, user.State, user.PostalCode));
        Assert.Equal(("US", "United States", 840), (user.Country.Code, user.Country.Name, user.Country.NumericCode));
        Assert.Null(user.Description);
    }

    [Fact]
    public async Task A_name_whose_login_another_account_uses_as_its_UPN_gets_the_next_number()
    {
        // ann.smith@corp.example.test (the AD DNS domain) is someone else's UPN, so a new ann.smith would make that login
        // match two accounts.
        _directory.Replace(new DirectoryAccount("S-1-5-21-100-200-300-1500", "a.smith.old", $"ann.smith@{FakeDirectory.DnsDomain}", "Ann Old", "CN=Ann Old,CN=Users,DC=example,DC=test", true));

        var response = await RegisterAsync(Ann);

        Assert.Equal("ann.smith1", response.PayloadAs<RegistrationResult>()?.SamAccountName);
    }

    [Fact]
    public async Task Taken_names_get_the_next_free_number()
    {
        _directory.OtherNames.Add("jordan.langley1@example.test");
        _directory.TakenDuringCreate.Add("jordan.langley2");
        var jordan = Ann with { GivenName = "Jordan", Initials = null, Surname = "Langley" };

        // jordan.langley is an existing account, jordan.langley1 a mail address in use, jordan.langley2 taken during the create.
        var first = await RegisterAsync(jordan);
        var second = await RegisterAsync(jordan);

        Assert.Equal("jordan.langley3", first.PayloadAs<RegistrationResult>()?.SamAccountName);
        Assert.Equal("jordan.langley4", second.PayloadAs<RegistrationResult>()?.SamAccountName);
        Assert.Contains($"CN=Jordan Langley 3,{Ou}", _directory.Registered.Keys);
        Assert.Equal("jordan.langley4@example.test", _directory.Registered[$"CN=Jordan Langley 4,{Ou}"].User.Names.UserPrincipalName);
    }

    [Fact]
    public async Task With_approval_required_the_account_is_left_disabled_and_marked_pending()
    {
        var canadian = Ann with { State = "ON", PostalCode = "k1a0b1", Country = "CA" };

        _policy["Registration:RequireApproval"] = "true";

        var response = await RegisterAsync(canadian);

        Assert.True(response.PayloadAs<RegistrationResult>()?.PendingApproval);
        var account = Assert.Single(_directory.Registered.Values);
        Assert.False(account.Enabled);
        Assert.NotNull(account.Password);
        Assert.Equal(RegistrationPolicy.PendingApprovalDescription, account.User.Description);
        Assert.Equal(("K1A 0B1", "CA", "Canada", 124), (account.User.PostalCode, account.User.Country.Code, account.User.Country.Name, account.User.Country.NumericCode));
    }

    public static TheoryData<string, RegistrationRequest> InvalidRequests => new()
    {
        { "First name", Ann with { GivenName = "  " } },
        { "First name", Ann with { GivenName = "李" } },
        { "First name", Ann with { GivenName = "Ann<script>" } },
        { "Last name", Ann with { Surname = new string('x', 41) } },
        { "Middle initial", Ann with { Initials = "B4" } },
        { "Recovery email", Ann with { RecoveryEmail = "not-an-email" } },
        { "Recovery email", Ann with { RecoveryEmail = "ann@Example.Test" } },
        { "Mobile phone", Ann with { MobilePhone = "555-1234" } },
        { "Mobile phone", Ann with { MobilePhone = "555 123 4567; DROP" } },
        { "Street address", Ann with { StreetAddress = "123 Pine\u0000St" } },
        { "City", Ann with { City = "" } },
        { "State / province", Ann with { State = "ZZ" } },
        { "State / province", Ann with { Country = "CA", PostalCode = "K1A 0B1" } },
        { "ZIP / postal code", Ann with { PostalCode = "6270" } },
        { "Country / region", Ann with { Country = "MX" } },
        { "Password", Ann with { Password = "" } },
    };

    [Theory]
    [MemberData(nameof(InvalidRequests))]
    public async Task Invalid_fields_are_named_and_nothing_is_created(string field, RegistrationRequest request)
    {
        var response = await RegisterAsync(request);

        Assert.Equal(RegistrationErrorCodes.InvalidFields, response.ErrorCode);
        Assert.Contains(field, response.ErrorMessage, StringComparison.Ordinal);
        Assert.Empty(_directory.CreateRequests);
    }

    [Fact]
    public async Task The_request_cannot_choose_names_ou_groups_or_flags()
    {
        var payload = JsonSerializer.SerializeToNode(Ann, ChannelProtocol.JsonOptions)!.AsObject();
        payload["samAccountName"] = "administrator";
        payload["userPrincipalName"] = "admin@example.test";
        payload["mail"] = "admin@example.test";
        payload["displayName"] = "Administrator";
        payload["container"] = "OU=Domain Controllers,DC=example,DC=test";
        payload["createIn"] = "CN=Users,DC=example,DC=test";
        payload["groups"] = new JsonArray("Domain Admins");
        payload["userAccountControl"] = 66048;
        payload["description"] = "approved";

        _policy["Registration:RequireApproval"] = "true";
        var response = await SendAsync(RegistrationOperations.Register, payload);

        Assert.True(response.Success, response.ErrorMessage);
        var account = Assert.Single(_directory.Registered.Values);
        Assert.Equal(new("ann.smith", "ann.smith@example.test", "ann.smith@example.test", "Ann B. Smith", "Ann B. Smith"), account.User.Names);
        Assert.Equal(Ou, account.User.Container);
        Assert.Equal(RegistrationPolicy.PendingApprovalDescription, account.User.Description);
        Assert.False(account.Enabled);
    }

    [Fact]
    public async Task Registrations_are_limited_per_hour_across_all_registrants()
    {
        _policy["Registration:MaxPerHour"] = "2";

        var first = await RegisterAsync(Ann);
        var second = await RegisterAsync(Ann with { GivenName = "Bea" });
        var third = await RegisterAsync(Ann with { GivenName = "Cy" });
        _time.Advance(RegistrationThrottle.Window);
        var later = await RegisterAsync(Ann with { GivenName = "Cy" });

        Assert.True(first.Success && second.Success);
        Assert.Equal(RegistrationErrorCodes.RateLimited, third.ErrorCode);
        Assert.True(later.Success, later.ErrorMessage);
        Assert.Equal(3, _directory.CreateRequests.Count);
    }

    [Fact]
    public async Task Refused_registrations_dont_use_up_the_hourly_limit()
    {
        _policy["Registration:MaxPerHour"] = "1";

        var rejected = await RegisterAsync(Ann with { Password = "Ann.Smith-2026" });
        var rejectedAgain = await RegisterAsync(Ann with { Password = "Ann.Smith-2027" });
        var created = await RegisterAsync(Ann);

        Assert.Equal(BrokerErrorCodes.PasswordRejected, rejected.ErrorCode);
        Assert.Equal(BrokerErrorCodes.PasswordRejected, rejectedAgain.ErrorCode);
        Assert.True(created.Success, created.ErrorMessage);
        Assert.Equal(RegistrationErrorCodes.RateLimited, (await RegisterAsync(Ann with { GivenName = "Bea" })).ErrorCode);
    }

    [Fact]
    public async Task Accounts_created_and_deleted_again_still_count_toward_a_higher_hourly_cap()
    {
        _policy["Registration:MaxPerHour"] = "1";
        var attempts = RegistrationThrottle.AttemptsPerAllowedAccount;

        for (var i = 0; i < attempts; i++)
        {
            Assert.Equal(BrokerErrorCodes.PasswordRejected, (await RegisterAsync(Ann with { Password = $"Ann.Smith-{i}" })).ErrorCode);
        }

        Assert.Equal(RegistrationErrorCodes.RateLimited, (await RegisterAsync(Ann)).ErrorCode);
        Assert.Equal(attempts, _directory.CreateRequests.Count);
    }

    [Fact]
    public async Task A_password_the_domain_rejects_removes_the_new_account()
    {
        var response = await RegisterAsync(Ann with { Password = "Ann.Smith-2026" });

        Assert.Equal(BrokerErrorCodes.PasswordRejected, response.ErrorCode);
        Assert.Empty(_directory.Registered);
        Assert.Equal([$"CN=Ann B. Smith,{Ou}"], _directory.Deleted);
    }

    [Fact]
    public async Task A_failure_after_the_account_exists_removes_it_again()
    {
        _directory.FailEnable = true;

        var response = await RegisterAsync(Ann);

        Assert.Equal(BrokerErrorCodes.BrokerError, response.ErrorCode);
        Assert.Empty(_directory.Registered);
        Assert.Single(_directory.Deleted);
    }

    [Fact]
    public async Task A_create_with_a_lost_answer_removes_the_account_and_counts_toward_the_limit()
    {
        _policy["Registration:MaxPerHour"] = "1";

        for (var i = 0; i < RegistrationThrottle.AttemptsPerAllowedAccount; i++)
        {
            _directory.LoseCreateAnswer = true;
            Assert.Equal(BrokerErrorCodes.BrokerError, (await RegisterAsync(Ann)).ErrorCode);
        }

        Assert.Empty(_directory.Registered);
        Assert.Equal(RegistrationThrottle.AttemptsPerAllowedAccount, _directory.Deleted.Count);
        Assert.Equal(RegistrationErrorCodes.RateLimited, (await RegisterAsync(Ann)).ErrorCode);
    }

    [Fact]
    public void The_request_never_prints_the_password()
    {
        Assert.DoesNotContain(GoodPassword, Ann.ToString(), StringComparison.Ordinal);
    }
}
