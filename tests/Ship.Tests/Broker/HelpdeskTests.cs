using System.Text.RegularExpressions;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Testing;
using Microsoft.Extensions.Time.Testing;
using Ship.Broker.Core;
using Ship.Broker.Core.Admin;
using Ship.Broker.Core.Authenticator;
using Ship.Broker.Core.Helpdesk;
using Ship.Broker.Core.Mail;
using Ship.Broker.Core.Notifications;
using Ship.Broker.Core.PasswordPolicies;
using Ship.Broker.Core.Questions;
using Ship.Channel;

namespace Ship.Tests.Broker;

public partial class HelpdeskTests
{
    private const string Staff = "OU=Staff,DC=example,DC=test";
    private const string GoodPassword = "Sup3r-Secret-Pass!";

    private static readonly Dictionary<string, string> AnnAnswers = new(StringComparer.Ordinal)
    {
        ["Name of my first teacher?"] = "Mrs Smith",
        ["My grandmother's town?"] = "Ghent",
        ["First concert I went to?"] = "Queen",
    };

    private readonly FakeTimeProvider _time = TestBroker.Clock();
    private readonly FakeDirectory _directory = new();
    private readonly FakeMailer _mailer = new();
    private readonly FakeLogCollector _logs = new();
    private readonly FixedPepper _pepper = new(3);
    private readonly FakeAuthenticatorFiles _authenticators = new();
    private readonly FixedAuthenticatorKey _authenticatorKey = new(6);
    private readonly Dictionary<string, string?> _policy = new()
    {
        ["Admin:Group"] = FakeDirectory.AdminGroup, ["Admin:ConfirmHelpdesk"] = "EveryTime",
        ["SecurityQuestions:Enabled"] = "true",
        ["Authenticator:Enabled"] = "true",
        ["Helpdesk:Enabled"] = "true",
        ["Helpdesk:Groups:0"] = FakeDirectory.HelpdeskGroup,
        ["Helpdesk:ScopeOus:0"] = Staff,
        ["Notifications:PortalAddress"] = "https://passwords.example.test/",
    };

    private readonly DirectoryAccount _kim;
    private readonly DirectoryAccount _lee;
    private TimeSpan _floor = TimeSpan.Zero;
    private FakeResponseFiles? _responseFiles;
    private IBrokerRequestHandler? _broker;
    private IServiceProvider? _services;

    public HelpdeskTests()
    {
        _kim = _directory.Add("1500", "kim.helpdesk", "kim@personal.example", groups: [FakeDirectory.DomainUsers, FakeDirectory.Helpdesk], container: "OU=IT,DC=example,DC=test");
        _lee = _directory.Add("1501", "lee.helpdesk", "lee@personal.example", groups: [FakeDirectory.DomainUsers, FakeDirectory.Helpdesk], container: "OU=IT,DC=example,DC=test");
        _directory.GroupMembers[FakeDirectory.HelpdeskGroup] = [_kim.Sid, _lee.Sid];
        _directory.AddHelpdeskTarget(FakeDirectory.Ann, "ann@personal.example");
        _directory.AddHelpdeskTarget(FakeDirectory.LockedBob, "bob@personal.example");
        _directory.AddHelpdeskTarget(FakeDirectory.JordanAsTarget, FakeDirectory.JordanRecoveryEmail, groups: [FakeDirectory.DomainUsers, FakeDirectory.AdminGroupSid]);
    }

    private IBrokerRequestHandler Broker => _broker ??= TestBroker.Create(_directory, _time, _floor, policy: _policy, logs: _logs, services: services =>
    {
        services.AddSingleton<IBrokerMailer>(_mailer);
        services.AddSingleton<IAnswerPepper>(_pepper);
        services.AddSingleton<IAuthenticatorStore>(_authenticators);
        services.AddSingleton<IAuthenticatorKey>(_authenticatorKey);
        if (_responseFiles is not null)
        {
            services.AddSingleton<IResponseStore>(_responseFiles);
        }
    }, built: provider => _services = provider);

    /// <summary>The security notices waiting to be sent, taken off the queue.</summary>
    private List<SecurityNotice> QueuedNotices()
    {
        var queue = _services!.GetRequiredService<NotificationOutbox>();
        var notices = new List<SecurityNotice>();
        while (queue.Reader.TryRead(out var notice))
        {
            notices.Add(notice);
        }

        return notices;
    }

    private static string Id(AdminUserDetails user) => user.Summary.Id.ToString("D");

    private Task<BrokerResponse> SendAsync(string operation, object payload) => Broker.SendAsync(_time, operation, payload);

    private Task<SessionRequest> SignInAsync(string username = "kim.helpdesk") => Broker.SignInAsync(_time, username);

    private Task<BrokerResponse> GetAsync(SessionRequest session, AdminUserDetails user) => SendAsync(HelpdeskOperations.Get, new HelpdeskUserRequest(session, Id(user)));

    private Task<BrokerResponse> UnlockAsync(SessionRequest session, AdminUserDetails user) => SendAsync(HelpdeskOperations.Unlock, new HelpdeskUserRequest(session, Id(user)));

    private Task<BrokerResponse> ResetAsync(SessionRequest session, AdminUserDetails user, HelpdeskResetMode mode, string? password = null, bool mustChange = true, bool unlock = false) =>
        SendAsync(HelpdeskOperations.ResetPassword, new HelpdeskResetRequest(session, Id(user), mode, password, mustChange, unlock));

    /// <summary>Sends a code to the user's recovery email and reads it back, the way a caller would.</summary>
    private async Task<HelpdeskUserCard> VerifyByCodeAsync(SessionRequest session, AdminUserDetails user)
    {
        var sent = await SendAsync(HelpdeskOperations.SendCode, new HelpdeskUserRequest(session, Id(user)));
        Assert.True(sent.Success, sent.ErrorMessage);
        var code = FakeMailer.CodeIn(await _mailer.NextAsync());
        var checkedCode = await SendAsync(HelpdeskOperations.CheckCode, new HelpdeskCodeRequest(session, Id(user), code));
        Assert.True(checkedCode.Success, checkedCode.ErrorMessage);
        return checkedCode.PayloadAs<HelpdeskUserCard>()!;
    }

    private List<string> Changes() => [.. _directory.AdminCalls.Where(call => !call.StartsWith("search", StringComparison.Ordinal))];

    [Fact]
    public async Task Helpdesk_members_get_the_helpdesk_and_everyone_else_is_refused()
    {
        var kim = await SignInAsync();
        var jordan = await SignInAsync("jordan.langley");

        Assert.True((await SendAsync(HelpdeskOperations.Capabilities, kim)).PayloadAs<HelpdeskCapabilities>()!.IsHelpdesk);
        var other = (await SendAsync(HelpdeskOperations.Capabilities, jordan)).PayloadAs<HelpdeskCapabilities>()!;
        Assert.False(other.IsHelpdesk);
        Assert.True(other.Enabled);
        Assert.Equal(HelpdeskErrorCodes.NotHelpdesk, (await SendAsync(HelpdeskOperations.Search, new HelpdeskSearchRequest(jordan, "ann"))).ErrorCode);
        Assert.Equal(HelpdeskErrorCodes.NotHelpdesk, (await GetAsync(jordan, FakeDirectory.Ann)).ErrorCode);
        Assert.Equal(HelpdeskErrorCodes.NotHelpdesk, (await UnlockAsync(jordan, FakeDirectory.LockedBob)).ErrorCode);
        Assert.Empty(_directory.HelpdeskSearches);
        Assert.Empty(Changes());
    }

    [Fact]
    public async Task The_helpdesk_never_changes_an_app_account()
    {
        _directory.Replace((await _directory.FindBySidAsync(FakeDirectory.Ann.Summary.Sid, TestContext.Current.CancellationToken))! with { IsAppAccount = true });
        var kim = await SignInAsync();

        var card = (await GetAsync(kim, FakeDirectory.Ann)).PayloadAs<HelpdeskUserCard>()!;

        Assert.Equal(HelpdeskTargets.AppAccountMessage, card.Refusal);
        Assert.Empty(card.Actions);
        Assert.Equal(HelpdeskErrorCodes.Protected, (await ResetAsync(kim, FakeDirectory.Ann, HelpdeskResetMode.Generated)).ErrorCode);
        Assert.Empty(Changes());
    }

    [Fact]
    public async Task Search_and_cards_stay_inside_the_scope_and_leave_out_protected_accounts()
    {
        var kim = await SignInAsync();

        var all = (await SendAsync(HelpdeskOperations.Search, new HelpdeskSearchRequest(kim, null))).PayloadAs<HelpdeskSearchResult>()!;

        Assert.Equal(["ann.example", "bob.locked", "jordan.langley"], all.Users.Select(user => user.SamAccountName).Order(StringComparer.Ordinal));
        Assert.Equal($"{Staff} by kim.helpdesk", Assert.Single(_directory.HelpdeskSearches));

        // Jordan is in the admin group: listed (membership isn't read per result) but never changeable.
        var jordan = (await GetAsync(kim, FakeDirectory.JordanAsTarget)).PayloadAs<HelpdeskUserCard>()!;
        Assert.NotNull(jordan.Refusal);
        Assert.Empty(jordan.Actions);
        Assert.Equal(HelpdeskErrorCodes.Protected, (await SendAsync(HelpdeskOperations.SendCode, new HelpdeskUserRequest(kim, Id(FakeDirectory.JordanAsTarget)))).ErrorCode);
        Assert.NotNull((await GetAsync(kim, FakeDirectory.ProtectedDana)).PayloadAs<HelpdeskUserCard>()!.Refusal);
        Assert.Equal(0, await _mailer.CountAfterSettlingAsync());

        _policy["Helpdesk:ScopeOus:0"] = "OU=Elsewhere,DC=example,DC=test";
        _broker = null;
        var elsewhere = await SignInAsync();
        Assert.Empty((await SendAsync(HelpdeskOperations.Search, new HelpdeskSearchRequest(elsewhere, null))).PayloadAs<HelpdeskSearchResult>()!.Users);
        Assert.Equal(HelpdeskErrorCodes.NotFound, (await GetAsync(elsewhere, FakeDirectory.Ann)).ErrorCode);
    }

    [Fact]
    public async Task Search_results_and_cards_carry_the_email_only_when_the_profile_fields_show_it()
    {
        var kim = await SignInAsync();
        var shown = (await SendAsync(HelpdeskOperations.Search, new HelpdeskSearchRequest(kim, null))).PayloadAs<HelpdeskSearchResult>()!;
        Assert.Equal(FakeDirectory.Ann.Summary.Mail, shown.Users.Single(user => user.Id == FakeDirectory.Ann.Summary.Id).Mail);

        _policy["Helpdesk:ProfileFields:0"] = "title";
        _broker = null;
        kim = await SignInAsync();
        var found = (await SendAsync(HelpdeskOperations.Search, new HelpdeskSearchRequest(kim, null))).PayloadAs<HelpdeskSearchResult>()!;
        var card = (await GetAsync(kim, FakeDirectory.Ann)).PayloadAs<HelpdeskUserCard>()!;

        Assert.NotEmpty(found.Users);
        Assert.All(found.Users, user => Assert.Null(user.Mail));
        Assert.Null(card.Summary.Mail);
        Assert.Equal(["Engineer"], card.Fields.Select(field => field.Value));
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task Search_matches_email_addresses_only_when_the_profile_fields_show_them(bool shown)
    {
        _directory.UpdateAdminUser(FakeDirectory.Ann.Summary.Id, user => user with { Summary = user.Summary with { Mail = "sunflower@personal.example" } });
        if (!shown)
        {
            _policy["Helpdesk:ProfileFields:0"] = "title";
        }

        var kim = await SignInAsync();
        var found = (await SendAsync(HelpdeskOperations.Search, new HelpdeskSearchRequest(kim, "sunflower@"))).PayloadAs<HelpdeskSearchResult>()!;
        var byName = (await SendAsync(HelpdeskOperations.Search, new HelpdeskSearchRequest(kim, "ann.ex"))).PayloadAs<HelpdeskSearchResult>()!;

        Assert.Equal(shown ? ["ann.example"] : [], found.Users.Select(user => user.SamAccountName));
        Assert.Equal(["ann.example"], byName.Users.Select(user => user.SamAccountName));
    }

    [Fact]
    public async Task Fellow_helpdesk_members_and_accounts_whose_groups_cant_be_read_are_refused()
    {
        _directory.AddHelpdeskTarget(FakeDirectory.LockedBob, "bob@personal.example", groups: [FakeDirectory.DomainUsers, FakeDirectory.Helpdesk]);
        _directory.Recovery[FakeDirectory.Ann.Summary.Sid] = ("ann@personal.example", 0, null);
        var kim = await SignInAsync();

        Assert.NotNull((await GetAsync(kim, FakeDirectory.LockedBob)).PayloadAs<HelpdeskUserCard>()!.Refusal);
        Assert.NotNull((await GetAsync(kim, FakeDirectory.Ann)).PayloadAs<HelpdeskUserCard>()!.Refusal);

        // An admin group that can't be found can't be ruled out either.
        _directory.Recovery[FakeDirectory.Ann.Summary.Sid] = ("ann@personal.example", 0, [FakeDirectory.DomainUsers]);
        _directory.GroupSids.Remove(FakeDirectory.AdminGroup);
        Assert.Equal(HelpdeskTargets.UnknownMessage, (await GetAsync(kim, FakeDirectory.Ann)).PayloadAs<HelpdeskUserCard>()!.Refusal);
        Assert.Equal(HelpdeskErrorCodes.Protected, (await UnlockAsync(kim, FakeDirectory.Ann)).ErrorCode);
        Assert.Empty(Changes());
    }

    [Fact]
    public async Task Actions_need_a_check_of_the_caller_for_this_helpdesk_user_and_this_account()
    {
        var kim = await SignInAsync();
        var lee = await SignInAsync("lee.helpdesk");

        Assert.Equal(HelpdeskErrorCodes.VerificationRequired, (await UnlockAsync(kim, FakeDirectory.LockedBob)).ErrorCode);
        var sent = (await SendAsync(HelpdeskOperations.SendCode, new HelpdeskUserRequest(kim, Id(FakeDirectory.LockedBob)))).PayloadAs<HelpdeskCodeSent>()!;
        Assert.Equal("b***@personal.example", sent.Address);
        var mail = await _mailer.NextAsync();
        Assert.Equal("bob@personal.example", mail.To);
        var code = FakeMailer.CodeIn(mail);

        // Lee can't use the code Kim sent, and a wrong code doesn't pass.
        Assert.Equal(HelpdeskErrorCodes.WrongCode, (await SendAsync(HelpdeskOperations.CheckCode, new HelpdeskCodeRequest(lee, Id(FakeDirectory.LockedBob), code))).ErrorCode);
        Assert.Equal(HelpdeskErrorCodes.WrongCode, (await SendAsync(HelpdeskOperations.CheckCode, new HelpdeskCodeRequest(kim, Id(FakeDirectory.LockedBob), "00000000"))).ErrorCode);
        var card = (await SendAsync(HelpdeskOperations.CheckCode, new HelpdeskCodeRequest(kim, Id(FakeDirectory.LockedBob), code))).PayloadAs<HelpdeskUserCard>()!;
        Assert.Equal(HelpdeskVerificationMethod.EmailCode, Assert.Single(card.Verified).Method);

        // The check counts for Kim and Bob only.
        Assert.Equal(HelpdeskErrorCodes.VerificationRequired, (await UnlockAsync(lee, FakeDirectory.LockedBob)).ErrorCode);
        Assert.Equal(HelpdeskErrorCodes.VerificationRequired, (await UnlockAsync(kim, FakeDirectory.Ann)).ErrorCode);
        Assert.Empty(Changes());

        var unlocked = await UnlockAsync(kim, FakeDirectory.LockedBob);

        Assert.True(unlocked.Success, unlocked.ErrorMessage);
        Assert.False(unlocked.PayloadAs<HelpdeskUserCard>()!.Summary.LockedOut);
        Assert.Equal($"unlock {FakeDirectory.LockedBob.Summary.Id} by kim.helpdesk", Assert.Single(Changes()));
        Assert.Contains(_logs.GetSnapshot(), record => record.Id.Id == 7560 &&
            record.Message.Contains("kim.helpdesk: unlock for bob.locked", StringComparison.Ordinal) &&
            record.Message.Contains("a code sent to their recovery email", StringComparison.Ordinal));
        Assert.DoesNotContain(_logs.GetSnapshot(), record => record.Message.Contains(code, StringComparison.Ordinal));

        // Checks expire.
        _time.Advance(TimeSpan.FromMinutes(11));
        Assert.Equal(HelpdeskErrorCodes.VerificationRequired, (await UnlockAsync(kim, FakeDirectory.LockedBob)).ErrorCode);
    }

    [Fact]
    public async Task Security_answers_check_the_caller_without_showing_them_but_only_count_where_the_policy_says()
    {
        _directory.Responses[FakeDirectory.Ann.Summary.Sid] =
            ShipResponseSet.Create([.. AnnAnswers.Select(pair => (pair.Key, false, pair.Value))], true, _time.GetUtcNow(), _pepper, TestBroker.AnswerHashIterations);
        var kim = await SignInAsync();

        var questions = (await SendAsync(HelpdeskOperations.Questions, new HelpdeskUserRequest(kim, Id(FakeDirectory.Ann)))).PayloadAs<HelpdeskQuestions>()!.Questions;
        Assert.Equal(2, questions.Count);
        Assert.All(questions, question => Assert.True(AnnAnswers.ContainsKey(question)));
        var wrong = await SendAsync(HelpdeskOperations.CheckAnswers,
            new HelpdeskAnswersRequest(kim, Id(FakeDirectory.Ann), [.. questions.Select(question => new HelpdeskAnswer(question, "no idea"))]));
        Assert.Equal(HelpdeskErrorCodes.WrongAnswers, wrong.ErrorCode);
        var right = await SendAsync(HelpdeskOperations.CheckAnswers,
            new HelpdeskAnswersRequest(kim, Id(FakeDirectory.Ann), [.. questions.Select(question => new HelpdeskAnswer(question, AnnAnswers[question]))]));
        Assert.Equal(HelpdeskVerificationMethod.SecurityQuestions, Assert.Single(right.PayloadAs<HelpdeskUserCard>()!.Verified).Method);

        // Answers are enough for a password reset, but clearing the questions needs a code by email or from the app.
        var cleared = await SendAsync(HelpdeskOperations.ClearQuestions, new HelpdeskUserRequest(kim, Id(FakeDirectory.Ann)));
        Assert.Equal(HelpdeskErrorCodes.VerificationRequired, cleared.ErrorCode);
        Assert.True((await ResetAsync(kim, FakeDirectory.Ann, HelpdeskResetMode.Generated)).Success);
        Assert.DoesNotContain(_logs.GetSnapshot(), record => record.Message.Contains("Mrs Smith", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Authenticator_codes_check_the_caller_once_and_recovery_codes_are_not_taken()
    {
        var sid = FakeDirectory.Ann.Summary.Sid;
        var secret = Authenticators.NewSecret();
        var recovery = new StoredRecoveryCode(ShipOtpFormat.HashRecoveryCode("abcdefghjk", sid, _authenticatorKey.Value.Span), false);
        _authenticators.Files[sid] = ShipOtpFormat.Write(new AuthenticatorRecord(secret, _time.GetUtcNow(), [recovery], OtpFormat.Ship), sid, _authenticatorKey.Value.Span);
        var kim = await SignInAsync();
        var code = Totp.Compute(secret, Totp.StepAt(_time.GetUtcNow()));
        Task<BrokerResponse> CheckAsync(string typed) => SendAsync(HelpdeskOperations.CheckAuthenticator, new HelpdeskCodeRequest(kim, Id(FakeDirectory.Ann), typed));

        Assert.Equal(HelpdeskErrorCodes.WrongCode, (await CheckAsync("abcdefghjk")).ErrorCode);
        var passed = await CheckAsync(code);
        Assert.Equal(HelpdeskVerificationMethod.Authenticator, Assert.Single(passed.PayloadAs<HelpdeskUserCard>()!.Verified).Method);
        Assert.Equal(HelpdeskErrorCodes.WrongCode, (await CheckAsync(code)).ErrorCode);

        var reset = await SendAsync(HelpdeskOperations.ResetAuthenticator, new HelpdeskUserRequest(kim, Id(FakeDirectory.Ann)));
        Assert.True(reset.Success, reset.ErrorMessage);
        Assert.False(_authenticators.Files.ContainsKey(sid));
    }

    [Fact]
    public async Task Authenticators_in_SHIPs_files_are_only_reset_where_AD_lets_the_helpdesk_user_write_pwdLastSet()
    {
        var sid = FakeDirectory.Ann.Summary.Sid;
        var secret = Authenticators.NewSecret();
        _authenticators.Files[sid] = ShipOtpFormat.Write(new AuthenticatorRecord(secret, _time.GetUtcNow(), [], OtpFormat.Ship), sid, _authenticatorKey.Value.Span);
        var kim = await SignInAsync();
        Assert.True((await SendAsync(HelpdeskOperations.CheckAuthenticator,
            new HelpdeskCodeRequest(kim, Id(FakeDirectory.Ann), Totp.Compute(secret, Totp.StepAt(_time.GetUtcNow()))))).Success);
        Task<BrokerResponse> ResetAppAsync() => SendAsync(HelpdeskOperations.ResetAuthenticator, new HelpdeskUserRequest(kim, Id(FakeDirectory.Ann)));

        _directory.Object(FakeDirectory.Ann.Summary.Id).DenyWrite.Add(HelpdeskFileSecrets.Marker);
        var denied = await ResetAppAsync();
        Assert.Equal(AdminErrorCodes.AccessDenied, denied.ErrorCode);
        Assert.Contains("pwdLastSet", denied.ErrorMessage, StringComparison.Ordinal);

        // Rights that can't be read refuse as well.
        _directory.Object(FakeDirectory.Ann.Summary.Id).DenyWrite.Clear();
        _directory.HiddenFromAdmins.Add(FakeDirectory.Ann.Summary.Id);
        Assert.Equal(AdminErrorCodes.AccessDenied, (await ResetAppAsync()).ErrorCode);
        Assert.True(_authenticators.Files.ContainsKey(sid));

        _directory.HiddenFromAdmins.Clear();
        Assert.True((await ResetAppAsync()).Success);
        Assert.False(_authenticators.Files.ContainsKey(sid));
    }

    [Fact]
    public async Task Security_answers_in_SHIPs_files_are_only_cleared_where_AD_lets_the_helpdesk_user_write_pwdLastSet()
    {
        _policy["SecurityQuestions:Storage"] = "BrokerFiles";
        _responseFiles = new FakeResponseFiles();
        var sid = FakeDirectory.Ann.Summary.Sid;
        _responseFiles.Files[sid] =
            ShipResponseSet.Create([.. AnnAnswers.Select(pair => (pair.Key, false, pair.Value))], true, _time.GetUtcNow(), _pepper, TestBroker.AnswerHashIterations);
        var kim = await SignInAsync();
        await VerifyByCodeAsync(kim, FakeDirectory.Ann);
        Task<BrokerResponse> ClearAsync() => SendAsync(HelpdeskOperations.ClearQuestions, new HelpdeskUserRequest(kim, Id(FakeDirectory.Ann)));

        _directory.Object(FakeDirectory.Ann.Summary.Id).DenyWrite.Add(HelpdeskFileSecrets.Marker);
        var denied = await ClearAsync();
        Assert.Equal(AdminErrorCodes.AccessDenied, denied.ErrorCode);
        Assert.Contains("pwdLastSet", denied.ErrorMessage, StringComparison.Ordinal);
        Assert.True(_responseFiles.Files.ContainsKey(sid));

        // Rights that can't be read refuse as well.
        _directory.Object(FakeDirectory.Ann.Summary.Id).DenyWrite.Clear();
        _directory.HiddenFromAdmins.Add(FakeDirectory.Ann.Summary.Id);
        Assert.Equal(AdminErrorCodes.AccessDenied, (await ClearAsync()).ErrorCode);
        Assert.True(_responseFiles.Files.ContainsKey(sid));

        _directory.HiddenFromAdmins.Clear();
        var cleared = await ClearAsync();
        Assert.True(cleared.Success, cleared.ErrorMessage);
        Assert.False(_responseFiles.Files.ContainsKey(sid));
    }

    [Fact]
    public async Task With_allowed_networks_the_helpdesk_only_works_from_inside_them_and_its_links_work_anywhere()
    {
        _policy["Admin:AllowedNetworks:0"] = "192.168.1.0/24";
        var kim = await SignInAsync() with { ClientAddress = "192.168.1.20" };
        var away = kim with { ClientAddress = "203.0.113.5" };

        await VerifyByCodeAsync(kim, FakeDirectory.Ann);
        var sent = await ResetAsync(kim, FakeDirectory.Ann, HelpdeskResetMode.Link);
        var outside = await SendAsync(HelpdeskOperations.Search, new HelpdeskSearchRequest(away, "ann"));
        var unknown = await UnlockAsync(kim with { ClientAddress = null }, FakeDirectory.LockedBob);
        var unvouched = await GetAsync(kim with { NoTrustedProxies = true }, FakeDirectory.Ann);
        var capabilities = (await SendAsync(HelpdeskOperations.Capabilities, away)).PayloadAs<HelpdeskCapabilities>()!;
        // The user opens the link wherever they are; it isn't the helpdesk's session.
        var token = LinkToken().Match((await _mailer.NextAsync()).TextBody).Groups[1].Value;
        var reset = await SendAsync(HelpdeskOperations.LinkReset, new HelpdeskLinkResetRequest(token, GoodPassword));

        Assert.True(sent.Success, sent.ErrorMessage);
        Assert.Equal(AdminErrorCodes.OutsideAllowedNetworks, outside.ErrorCode);
        Assert.Equal(AdminErrorCodes.OutsideAllowedNetworks, unknown.ErrorCode);
        Assert.Equal(AdminErrorCodes.OutsideAllowedNetworks, unvouched.ErrorCode);
        Assert.False(capabilities.IsHelpdesk);
        Assert.True(capabilities.OutsideAllowedNetworks);
        Assert.True(reset.Success, reset.ErrorMessage);
        Assert.Empty(_directory.HelpdeskSearches);
        Assert.DoesNotContain(Changes(), call => call.Contains("unlock", StringComparison.OrdinalIgnoreCase));
        var refusals = _logs.GetSnapshot().Where(record => record.Id.Id == 7600).Select(record => record.Message).ToList();
        Assert.Equal(4, refusals.Count);
        Assert.Contains(refusals, message => message.Contains("Helpdesk refused kim.helpdesk from 203.0.113.5", StringComparison.Ordinal));
    }

    [Fact]
    public async Task The_helpdesk_refuses_every_network_while_the_Admin_section_cant_be_used()
    {
        _policy["Admin:AllowedNetworks:0"] = "not a network";
        var kim = await SignInAsync() with { ClientAddress = "192.168.1.20" };

        var search = await SendAsync(HelpdeskOperations.Search, new HelpdeskSearchRequest(kim, "ann"));

        Assert.Equal(AdminErrorCodes.OutsideAllowedNetworks, search.ErrorCode);
        Assert.Contains(_logs.GetSnapshot(), record => record.Id.Id == 7600 && record.Message.Contains("Admin section can't be used", StringComparison.Ordinal));
    }
    [Fact]
    public async Task A_link_stops_working_once_the_password_was_changed_some_other_way()
    {
        var kim = await SignInAsync();
        await VerifyByCodeAsync(kim, FakeDirectory.Ann);
        Assert.True((await ResetAsync(kim, FakeDirectory.Ann, HelpdeskResetMode.Link)).Success);
        var token = LinkToken().Match((await _mailer.NextAsync()).TextBody).Groups[1].Value;
        // Meanwhile an admin resets the password (say after a compromise), and the user must change it.
        await ((IAdminDirectory)_directory).ResetPasswordAsync(FakeDirectory.Jordan, FakeDirectory.Ann.Summary.Id, "Admin-Chosen-Pass-9!", true, false, TestContext.Current.CancellationToken);

        var used = await SendAsync(HelpdeskOperations.LinkReset, new HelpdeskLinkResetRequest(token, GoodPassword));

        Assert.Equal(HelpdeskErrorCodes.LinkInvalid, used.ErrorCode);
        Assert.Equal("Admin-Chosen-Pass-9!", _directory.ResetPasswords[FakeDirectory.Ann.Summary.Id]);
        Assert.Contains(_logs.GetSnapshot(), record => record.Id.Id == 7578 && record.Message.Contains("password changed since the link was sent", StringComparison.Ordinal));
    }

    [Fact]
    public async Task No_link_goes_to_an_account_that_must_change_its_password_already()
    {
        // pwdLastSet is 0 then, so a later reset with "must change" would look the same and the link couldn't tell.
        var kim = await SignInAsync();
        Assert.True((await GetAsync(kim, FakeDirectory.Ann)).PayloadAs<HelpdeskUserCard>()!.Reset!.Link);
        await ((IAdminDirectory)_directory).ResetPasswordAsync(FakeDirectory.Jordan, FakeDirectory.Ann.Summary.Id, "Admin-Chosen-Pass-9!", true, false, TestContext.Current.CancellationToken);
        var card = await VerifyByCodeAsync(kim, FakeDirectory.Ann);

        var link = await ResetAsync(kim, FakeDirectory.Ann, HelpdeskResetMode.Link);

        // The card doesn't offer it either, so the page picks a way that works.
        Assert.Equal((false, true), (card.Reset!.Link, card.Reset.Generated));
        Assert.Equal(HelpdeskErrorCodes.MethodUnavailable, link.ErrorCode);
        Assert.Contains("generated or typed password", link.ErrorMessage, StringComparison.Ordinal);
        Assert.Equal("Admin-Chosen-Pass-9!", _directory.ResetPasswords[FakeDirectory.Ann.Summary.Id]);
    }
    [Fact]
    public async Task A_link_unlocks_the_account_only_when_the_caller_check_met_the_unlock_rule()
    {
        _policy["Helpdesk:UnlockVerification"] = "CodeOrAuthenticator";
        var bob = FakeDirectory.LockedBob.Summary;
        _directory.Responses[bob.Sid] =
            ShipResponseSet.Create([.. AnnAnswers.Select(pair => (pair.Key, false, pair.Value))], true, _time.GetUtcNow(), _pepper, TestBroker.AnswerHashIterations);
        var kim = await SignInAsync();
        var questions = (await SendAsync(HelpdeskOperations.Questions, new HelpdeskUserRequest(kim, Id(FakeDirectory.LockedBob)))).PayloadAs<HelpdeskQuestions>()!.Questions;
        Assert.True((await SendAsync(HelpdeskOperations.CheckAnswers,
            new HelpdeskAnswersRequest(kim, Id(FakeDirectory.LockedBob), [.. questions.Select(question => new HelpdeskAnswer(question, AnnAnswers[question]))]))).Success);

        // Answers are enough for a password reset, but not for unlocking.
        Assert.True((await ResetAsync(kim, FakeDirectory.LockedBob, HelpdeskResetMode.Link)).Success);
        var token = LinkToken().Match((await _mailer.NextAsync()).TextBody).Groups[1].Value;
        var reset = await SendAsync(HelpdeskOperations.LinkReset, new HelpdeskLinkResetRequest(token, GoodPassword));

        Assert.True(reset.Success, reset.ErrorMessage);
        Assert.Equal(GoodPassword, _directory.ResetPasswords[bob.Id]);
        var after = await ((IAdminDirectory)_directory).GetUserAsync(FakeDirectory.Jordan, AdminTarget.FromGuid(bob.Id), TestContext.Current.CancellationToken);
        Assert.True(after!.Summary.LockedOut);
        Assert.True(reset.PayloadAs<HelpdeskLinkResetResult>()!.StillLockedOut);
    }

    [Fact]
    public async Task A_link_that_sets_the_password_but_cant_unlock_says_the_account_is_still_locked()
    {
        var bob = FakeDirectory.LockedBob.Summary;
        var kim = await SignInAsync();
        await VerifyByCodeAsync(kim, FakeDirectory.LockedBob);
        Assert.True((await ResetAsync(kim, FakeDirectory.LockedBob, HelpdeskResetMode.Link)).Success);
        var token = LinkToken().Match((await _mailer.NextAsync()).TextBody).Groups[1].Value;
        _directory.NextChangeOutcome = AdminChangeOutcome.PartiallyApplied;

        var reset = await SendAsync(HelpdeskOperations.LinkReset, new HelpdeskLinkResetRequest(token, GoodPassword));

        Assert.True(reset.Success, reset.ErrorMessage);
        Assert.Equal(("bob.locked", bob.Sid, true), reset.PayloadAs<HelpdeskLinkResetResult>() is { } set ? (set.SamAccountName, set.Sid, set.StillLockedOut) : default);
        Assert.Contains(Changes(), call => call.StartsWith("reset ", StringComparison.Ordinal));
        Assert.Equal(HelpdeskErrorCodes.LinkInvalid, (await SendAsync(HelpdeskOperations.LinkReset, new HelpdeskLinkResetRequest(token, GoodPassword))).ErrorCode);
    }
    [Fact]
    public async Task An_unusable_link_waits_out_the_failure_floor_without_holding_up_other_changes()
    {
        _floor = TimeSpan.FromSeconds(3);
        var jordan = await SignInAsync("jordan.langley");
        var bogus = SendAsync(HelpdeskOperations.LinkReset, new HelpdeskLinkResetRequest("h1." + new string('A', 43), GoodPassword));

        // The refused link is now waiting on the test's clock; an admin's change still goes straight through.
        var unlock = await SendAsync(AdminOperations.Unlock, new AdminUserRequest(jordan, FakeDirectory.LockedBob.Summary.Id.ToString("D")));

        Assert.True(unlock.Success, unlock.ErrorMessage);
        Assert.False(bogus.IsCompleted);
        _time.Advance(TimeSpan.FromSeconds(4));
        Assert.Equal(HelpdeskErrorCodes.LinkInvalid, (await bogus).ErrorCode);
    }
    [Fact]
    public async Task A_link_lets_the_user_choose_a_password_which_is_set_as_the_helpdesk_user_once()
    {
        var kim = await SignInAsync();
        await VerifyByCodeAsync(kim, FakeDirectory.Ann);

        var sent = (await ResetAsync(kim, FakeDirectory.Ann, HelpdeskResetMode.Link)).PayloadAs<HelpdeskResetResult>()!;

        Assert.Null(sent.Password);
        Assert.Equal("a***@personal.example", sent.LinkSentTo);
        Assert.Empty(Changes());
        var mail = await _mailer.NextAsync();
        Assert.Equal("ann@personal.example", mail.To);
        var token = LinkToken().Match(mail.TextBody).Groups[1].Value;
        Assert.StartsWith("https://passwords.example.test/set-password#h1.", LinkToken().Match(mail.TextBody).Value, StringComparison.Ordinal);
        var info = (await SendAsync(HelpdeskOperations.LinkCheck, new HelpdeskLinkRequest(token))).PayloadAs<HelpdeskLinkInfo>()!;
        Assert.Equal("ann.example", info.SamAccountName);

        // A password the domain refuses leaves the link for another try.
        Assert.Equal(BrokerErrorCodes.PasswordRejected, (await SendAsync(HelpdeskOperations.LinkReset, new HelpdeskLinkResetRequest(token, "Sh0rt!"))).ErrorCode);
        var reset = await SendAsync(HelpdeskOperations.LinkReset, new HelpdeskLinkResetRequest(token, GoodPassword));

        Assert.True(reset.Success, reset.ErrorMessage);
        Assert.Equal((FakeDirectory.Ann.Summary.Sid, false), reset.PayloadAs<HelpdeskLinkResetResult>() is { } set ? (set.Sid, set.StillLockedOut) : default);
        Assert.Equal(GoodPassword, _directory.ResetPasswords[FakeDirectory.Ann.Summary.Id]);
        Assert.All(Changes(), call => Assert.EndsWith("by kim.helpdesk", call, StringComparison.Ordinal));
        var again = await SendAsync(HelpdeskOperations.LinkReset, new HelpdeskLinkResetRequest(token, GoodPassword + "2"));
        var unknown = await SendAsync(HelpdeskOperations.LinkCheck, new HelpdeskLinkRequest("h1.not-a-real-token"));
        Assert.Equal(HelpdeskErrorCodes.LinkInvalid, again.ErrorCode);
        Assert.Equal((unknown.ErrorCode, unknown.ErrorMessage), (again.ErrorCode, again.ErrorMessage));
        Assert.DoesNotContain(_logs.GetSnapshot(), record => record.Message.Contains(token, StringComparison.Ordinal) || record.Message.Contains(GoodPassword, StringComparison.Ordinal));
    }

    [Theory]
    [InlineData(null, null, "https://passwords.example.test/set-password#")]
    [InlineData("https://old.example.test/", null, "https://old.example.test/set-password#")]
    [InlineData(null, "false", null)]
    public async Task Links_point_to_the_portal_address_unless_the_old_setting_is_there_and_can_be_turned_off(string? old, string? allowed, string? expected)
    {
        foreach (var (key, value) in new[] { ("Helpdesk:SetPasswordLinkAddress", old), ("Helpdesk:AllowSetPasswordLink", allowed) })
        {
            if (value is not null)
            {
                _policy[key] = value;
            }
        }

        var kim = await SignInAsync();
        var card = await VerifyByCodeAsync(kim, FakeDirectory.Ann);

        var sent = await ResetAsync(kim, FakeDirectory.Ann, HelpdeskResetMode.Link);

        Assert.Equal(expected is not null, card.Reset!.Link);
        if (expected is null)
        {
            Assert.Equal(HelpdeskErrorCodes.ActionOff, sent.ErrorCode);
            return;
        }

        Assert.True(sent.Success, sent.ErrorMessage);
        Assert.StartsWith(expected + "h1.", LinkToken().Match((await _mailer.NextAsync()).TextBody).Value, StringComparison.Ordinal);
    }

    private async Task<SettingsUpdateResult> SaveHelpdeskAsync(object values) => await SaveSectionAsync(HelpdeskPolicy.SectionName, values);

    private async Task<SettingsUpdateResult> SaveSectionAsync(string section, object values)
    {
        var jordan = await SignInAsync("jordan.langley");
        var get = await SendAsync(SettingsOperations.Get, new SettingsGetRequest(jordan, section));
        Assert.True(get.Success, get.ErrorMessage);
        var version = Assert.Single(get.PayloadAs<SettingsOverview>()!.Details).Version;
        var saved = await SendAsync(SettingsOperations.Update, new SettingsUpdateRequest(jordan, section, version, System.Text.Json.JsonSerializer.SerializeToElement(values)));
        Assert.True(saved.Success, saved.ErrorMessage);
        return saved.PayloadAs<SettingsUpdateResult>()!;
    }

    [Fact]
    public async Task A_link_already_sent_stops_working_once_links_are_turned_off()
    {
        var kim = await SignInAsync();
        await VerifyByCodeAsync(kim, FakeDirectory.Ann);
        Assert.True((await ResetAsync(kim, FakeDirectory.Ann, HelpdeskResetMode.Link)).Success);
        var token = LinkToken().Match((await _mailer.NextAsync()).TextBody).Groups[1].Value;

        Assert.True((await SaveHelpdeskAsync(new { AllowSetPasswordLink = false })).Saved);
        var check = await SendAsync(HelpdeskOperations.LinkCheck, new HelpdeskLinkRequest(token));
        var reset = await SendAsync(HelpdeskOperations.LinkReset, new HelpdeskLinkResetRequest(token, GoodPassword));

        Assert.Equal((HelpdeskErrorCodes.LinkInvalid, HelpdeskErrorCodes.LinkInvalid), (check.ErrorCode, reset.ErrorCode));
        Assert.False(_directory.ResetPasswords.ContainsKey(FakeDirectory.Ann.Summary.Id));
    }

    [Fact]
    public async Task Links_still_work_while_the_Notifications_section_cant_be_used()
    {
        _policy["Notifications:ReminderDays:0"] = "ninety";
        var kim = await SignInAsync();
        await VerifyByCodeAsync(kim, FakeDirectory.Ann);

        Assert.True((await ResetAsync(kim, FakeDirectory.Ann, HelpdeskResetMode.Link)).Success);
        var link = LinkToken().Match((await _mailer.NextAsync()).TextBody);
        var reset = await SendAsync(HelpdeskOperations.LinkReset, new HelpdeskLinkResetRequest(link.Groups[1].Value, GoodPassword));

        Assert.StartsWith("https://passwords.example.test/set-password#h1.", link.Value, StringComparison.Ordinal);
        Assert.True(reset.Success, reset.ErrorMessage);
        Assert.Equal(GoodPassword, _directory.ResetPasswords[FakeDirectory.Ann.Summary.Id]);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task Links_as_the_only_way_to_reset_need_an_address_for_them(bool portal)
    {
        if (!portal)
        {
            _policy.Remove("Notifications:PortalAddress");
        }

        var saved = await SaveHelpdeskAsync(new { AllowGeneratedPassword = false, AllowTypedPassword = false });

        Assert.Equal(portal, saved.Saved);
        string[] expected = portal ? [] : ["AllowGeneratedPassword"];
        Assert.Equal(expected, saved.Errors.Select(error => error.Field));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task The_portal_address_stays_while_links_are_the_helpdesks_only_way_to_reset(bool otherWays)
    {
        _policy["Helpdesk:AllowGeneratedPassword"] = otherWays.ToString();
        _policy["Helpdesk:AllowTypedPassword"] = "false";

        var other = await SaveSectionAsync(NotificationsPolicy.SectionName, new { PortalAddress = "https://passwords.example.test/", NewSignIn = true });
        var clear = await SaveSectionAsync(NotificationsPolicy.SectionName, new { PortalAddress = (string?)null });

        Assert.True(other.Saved);
        Assert.Equal(otherWays, clear.Saved);
        string[] expected = otherWays ? [] : ["PortalAddress"];
        Assert.Equal(expected, clear.Errors.Select(error => error.Field));
    }

    private async Task<SettingsUpdateResult> ResetSectionAsync(string section)
    {
        var jordan = await SignInAsync("jordan.langley");
        var get = await SendAsync(SettingsOperations.Get, new SettingsGetRequest(jordan, section));
        var version = Assert.Single(get.PayloadAs<SettingsOverview>()!.Details).Version;
        var reset = await SendAsync(SettingsOperations.Reset, new SettingsResetRequest(jordan, section, version));
        Assert.True(reset.Success, reset.ErrorMessage);
        return reset.PayloadAs<SettingsUpdateResult>()!;
    }

    [Fact]
    public async Task Either_address_may_go_while_the_other_stays_for_a_links_only_helpdesk_but_not_the_last()
    {
        _policy["Helpdesk:AllowGeneratedPassword"] = "false";
        _policy["Helpdesk:AllowTypedPassword"] = "false";
        _policy["MailTemplates:PortalAddress"] = "https://old.example.test/";

        Assert.True((await ResetSectionAsync(NotificationsPolicy.SectionName)).Saved);
        Assert.False((await SaveSectionAsync(MailTemplatesPolicy.SectionName, new { PortalAddress = (string?)null })).Saved);
        Assert.False((await ResetSectionAsync(MailTemplatesPolicy.SectionName)).Saved);
        Assert.True((await SaveSectionAsync(NotificationsPolicy.SectionName, new { PortalAddress = "https://passwords.example.test/" })).Saved);
        Assert.True((await ResetSectionAsync(MailTemplatesPolicy.SectionName)).Saved);
        var last = await ResetSectionAsync(NotificationsPolicy.SectionName);

        Assert.False(last.Saved);
        Assert.Equal(["PortalAddress"], last.Errors.Select(error => error.Field));
    }

    [Fact]
    public async Task A_links_only_helpdesk_without_an_address_doesnt_block_other_notification_changes()
    {
        _policy["Helpdesk:AllowGeneratedPassword"] = "false";
        _policy["Helpdesk:AllowTypedPassword"] = "false";
        _policy.Remove("Notifications:PortalAddress");

        Assert.True((await SaveSectionAsync(NotificationsPolicy.SectionName, new { NewSignIn = true })).Saved);
    }
    [Fact]
    public async Task Without_a_portal_address_the_helpdesk_offers_no_links()
    {
        _policy.Remove("Notifications:PortalAddress");
        var kim = await SignInAsync();
        var card = await VerifyByCodeAsync(kim, FakeDirectory.Ann);

        var sent = await ResetAsync(kim, FakeDirectory.Ann, HelpdeskResetMode.Link);

        Assert.False(card.Reset!.Link);
        Assert.Equal(HelpdeskErrorCodes.ActionOff, sent.ErrorCode);
    }

    [Fact]
    public async Task A_link_whose_password_rules_cant_be_read_says_so_rather_than_sending_others()
    {
        _policy["PasswordRules:MaxCharacterRun"] = "1";
        var kim = await SignInAsync();
        await VerifyByCodeAsync(kim, FakeDirectory.Ann);
        Assert.True((await ResetAsync(kim, FakeDirectory.Ann, HelpdeskResetMode.Link)).Success);
        var token = LinkToken().Match((await _mailer.NextAsync()).TextBody).Groups[1].Value;

        var info = (await SendAsync(HelpdeskOperations.LinkCheck, new HelpdeskLinkRequest(token))).PayloadAs<HelpdeskLinkInfo>()!;

        Assert.Equal((null, true), (info.Policy, info.RulesUnavailable));
        Assert.Contains(_logs.GetSnapshot(), record => record.Id.Id == 7581 && record.Message.Contains("ann.example", StringComparison.Ordinal));
    }

    [Fact]
    public async Task A_link_stops_working_when_its_sender_leaves_the_helpdesk()
    {
        var kim = await SignInAsync();
        await VerifyByCodeAsync(kim, FakeDirectory.Ann);
        Assert.True((await ResetAsync(kim, FakeDirectory.Ann, HelpdeskResetMode.Link)).Success);
        var token = LinkToken().Match((await _mailer.NextAsync()).TextBody).Groups[1].Value;

        _directory.GroupMembers[FakeDirectory.HelpdeskGroup].Remove(_kim.Sid);
        var reset = await SendAsync(HelpdeskOperations.LinkReset, new HelpdeskLinkResetRequest(token, GoodPassword));

        Assert.Equal(HelpdeskErrorCodes.LinkInvalid, reset.ErrorCode);
        Assert.False(_directory.ResetPasswords.ContainsKey(FakeDirectory.Ann.Summary.Id));
        _directory.GroupMembers[FakeDirectory.HelpdeskGroup].Add(_kim.Sid);
        Assert.Equal(HelpdeskErrorCodes.LinkInvalid, (await SendAsync(HelpdeskOperations.LinkReset, new HelpdeskLinkResetRequest(token, GoodPassword))).ErrorCode);

        // A new link stops working when the account becomes an admin's before it's used.
        Assert.True((await ResetAsync(kim, FakeDirectory.Ann, HelpdeskResetMode.Link)).Success);
        var second = LinkToken().Match((await _mailer.NextAsync()).TextBody).Groups[1].Value;
        _directory.Recovery[FakeDirectory.Ann.Summary.Sid] = ("ann@personal.example", 0, [FakeDirectory.DomainUsers, FakeDirectory.AdminGroupSid]);
        Assert.Equal(HelpdeskErrorCodes.LinkInvalid, (await SendAsync(HelpdeskOperations.LinkReset, new HelpdeskLinkResetRequest(second, GoodPassword))).ErrorCode);
        Assert.False(_directory.ResetPasswords.ContainsKey(FakeDirectory.Ann.Summary.Id));
    }

    [Fact]
    public async Task Links_that_dont_work_all_get_the_same_answer_after_the_same_wait()
    {
        _floor = TimeSpan.FromSeconds(3);
        var kim = await SignInAsync();
        await VerifyByCodeAsync(kim, FakeDirectory.Ann);
        Assert.True((await ResetAsync(kim, FakeDirectory.Ann, HelpdeskResetMode.Link)).Success);
        var expired = LinkToken().Match((await _mailer.NextAsync()).TextBody).Groups[1].Value;
        _time.Advance(TimeSpan.FromMinutes(61));

        Task<BrokerResponse>[] refused =
        [
            SendAsync(HelpdeskOperations.LinkCheck, new HelpdeskLinkRequest("h1.not-a-real-token")),
            SendAsync(HelpdeskOperations.LinkReset, new HelpdeskLinkResetRequest("h1.not-a-real-token", GoodPassword)),
            SendAsync(HelpdeskOperations.LinkCheck, new HelpdeskLinkRequest(expired)),
            SendAsync(HelpdeskOperations.LinkReset, new HelpdeskLinkResetRequest(expired, GoodPassword)),
        ];
        var waited = await TestBroker.AdvanceUntilDoneAsync(_time, TimeSpan.FromSeconds(10), refused);

        Assert.All(waited, wait => Assert.True(wait >= _floor, $"Answered after {wait}."));
        var answers = await Task.WhenAll(refused);
        Assert.Equal((HelpdeskErrorCodes.LinkInvalid, HelpdeskLinkCheckOperation.InvalidMessage), Assert.Single(answers.Select(answer => (answer.ErrorCode, answer.ErrorMessage)).Distinct()));
    }

    [Fact]
    public async Task A_link_whose_mail_fails_is_ended()
    {
        var kim = await SignInAsync();
        await VerifyByCodeAsync(kim, FakeDirectory.Ann);
        _mailer.Failure = new IOException("The mail server refused it.");

        Assert.True((await ResetAsync(kim, FakeDirectory.Ann, HelpdeskResetMode.Link)).Success);

        for (var i = 0; i < 100 && !_logs.GetSnapshot().Any(record => record.Id.Id == 7568); i++)
        {
            await Task.Delay(20, TestContext.Current.CancellationToken);
        }

        Assert.Contains(_logs.GetSnapshot(), record => record.Id.Id == 7568 && record.Message.Contains("the link was ended", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Generated_passwords_come_from_the_broker_and_have_to_be_changed()
    {
        var kim = await SignInAsync();
        await VerifyByCodeAsync(kim, FakeDirectory.LockedBob);

        Assert.Equal(HelpdeskErrorCodes.ActionOff, (await ResetAsync(kim, FakeDirectory.LockedBob, HelpdeskResetMode.Generated, mustChange: false)).ErrorCode);
        Assert.Equal(HelpdeskErrorCodes.ActionOff, (await ResetAsync(kim, FakeDirectory.LockedBob, HelpdeskResetMode.Typed, GoodPassword)).ErrorCode);
        Assert.Equal(BrokerErrorCodes.InvalidRequest, (await ResetAsync(kim, FakeDirectory.LockedBob, HelpdeskResetMode.Generated, GoodPassword)).ErrorCode);
        var reset = (await ResetAsync(kim, FakeDirectory.LockedBob, HelpdeskResetMode.Generated, unlock: true)).PayloadAs<HelpdeskResetResult>()!;

        Assert.Equal(reset.Password, _directory.ResetPasswords[FakeDirectory.LockedBob.Summary.Id]);
        Assert.Equal(FakeDirectory.LockedBob.Summary.Sid, reset.Sid);
        Assert.True(reset.Password!.Length >= 16);
        Assert.True(reset.User.PasswordMustChange);
        Assert.False(reset.User.Summary.LockedOut);
        Assert.DoesNotContain(reset.Password, reset.ToString(), StringComparison.Ordinal);
        Assert.DoesNotContain(_logs.GetSnapshot(), record => record.Message.Contains(reset.Password, StringComparison.Ordinal));
    }

    [Fact]
    public async Task A_reset_with_must_change_is_refused_while_the_user_may_not_change_their_password()
    {
        var kim = await SignInAsync();
        await VerifyByCodeAsync(kim, FakeDirectory.LockedBob);
        var id = FakeDirectory.LockedBob.Summary.Id;
        _directory.CannotChangePassword.Add(id);

        var refused = await ResetAsync(kim, FakeDirectory.LockedBob, HelpdeskResetMode.Generated, unlock: true);

        Assert.Equal(AdminErrorCodes.MustChangeNotPossible, refused.ErrorCode);
        Assert.Contains("User cannot change password", refused.ErrorMessage, StringComparison.Ordinal);
        Assert.False(_directory.ResetPasswords.ContainsKey(id));
        _directory.CannotChangePassword.Remove(id);
        Assert.True((await ResetAsync(kim, FakeDirectory.LockedBob, HelpdeskResetMode.Generated)).Success);
    }

    [Fact]
    public async Task Resets_unlocks_and_links_tell_the_user_naming_the_helpdesk_user_and_nothing_secret()
    {
        var kim = await SignInAsync();
        await VerifyByCodeAsync(kim, FakeDirectory.LockedBob);

        var reset = (await ResetAsync(kim, FakeDirectory.LockedBob, HelpdeskResetMode.Generated)).PayloadAs<HelpdeskResetResult>()!;
        Assert.True((await UnlockAsync(kim, FakeDirectory.LockedBob)).Success);

        var notices = QueuedNotices();
        Assert.Equal([SecurityEvent.PasswordReset, SecurityEvent.AccountUnlocked], notices.Select(notice => notice.Kind));
        Assert.All(notices, notice =>
        {
            Assert.Equal(FakeDirectory.LockedBob.Summary.Sid, notice.Sid);
            Assert.True(notice.ByHelpdesk);
            Assert.Equal(_kim.DisplayName, notice.Admin);
            Assert.Null(notice.ClientAddress);
            Assert.DoesNotContain(reset.Password!, notice.ToString(), StringComparison.Ordinal);
        });

        // A link tells the user once they use it (from their own browser's address), not when it's sent.
        await VerifyByCodeAsync(kim, FakeDirectory.Ann);
        Assert.True((await ResetAsync(kim, FakeDirectory.Ann, HelpdeskResetMode.Link)).Success);
        var token = LinkToken().Match((await _mailer.NextAsync()).TextBody).Groups[1].Value;
        Assert.Empty(QueuedNotices());
        var now = _time.GetUtcNow();
        var used = await Broker.HandleAsync(new BrokerRequest(Guid.NewGuid(), HelpdeskOperations.LinkReset, now, now.AddSeconds(30),
            System.Text.Json.JsonSerializer.SerializeToElement(new HelpdeskLinkResetRequest(token, GoodPassword), ChannelProtocol.JsonOptions), "203.0.113.9"),
            TestContext.Current.CancellationToken);

        Assert.True(used.Success, used.ErrorMessage);
        var linked = Assert.Single(QueuedNotices());
        Assert.Equal((SecurityEvent.PasswordSetWithLink, FakeDirectory.Ann.Summary.Sid, _kim.DisplayName, "203.0.113.9", true),
            (linked.Kind, linked.Sid, linked.Admin, linked.ClientAddress, linked.ByHelpdesk));

        // Each kind follows its own setting.
        _policy["Notifications:PasswordReset"] = "false";
        _policy["Notifications:AccountUnlocked"] = "false";
        _broker = null;
        var again = await SignInAsync();
        await VerifyByCodeAsync(again, FakeDirectory.LockedBob);
        Assert.True((await ResetAsync(again, FakeDirectory.LockedBob, HelpdeskResetMode.Generated)).Success);
        Assert.True((await UnlockAsync(again, FakeDirectory.LockedBob)).Success);
        Assert.Empty(QueuedNotices());
    }

    [Fact]
    public async Task Generated_passwords_and_the_checklist_follow_the_users_own_fine_grained_policy()
    {
        _directory.AddPasswordSettings(960, "Long passwords", 5, (PasswordSettingsText.MinimumLength, "24"));
        _directory.Object(FakeDirectory.Ann.Summary.Id).Values[PasswordSettingsText.Resultant] = ["CN=Long passwords," + FakeDirectory.PasswordSettingsContainerDn];
        var kim = await SignInAsync();

        var annRules = (await SendAsync(HelpdeskOperations.PasswordRules, new HelpdeskUserRequest(kim, Id(FakeDirectory.Ann)))).PayloadAs<HelpdeskPasswordRules>()!;
        var bobRules = (await SendAsync(HelpdeskOperations.PasswordRules, new HelpdeskUserRequest(kim, Id(FakeDirectory.LockedBob)))).PayloadAs<HelpdeskPasswordRules>()!;
        var jordanRules = await SendAsync(HelpdeskOperations.PasswordRules, new HelpdeskUserRequest(kim, Id(FakeDirectory.JordanAsTarget)));

        Assert.Equal((24, true), (annRules.Policy.MinimumLength, annRules.FineGrained));
        Assert.False(bobRules.FineGrained);
        Assert.Equal(HelpdeskErrorCodes.Protected, jordanRules.ErrorCode);
        await VerifyByCodeAsync(kim, FakeDirectory.Ann);

        // The set-password page checks a link's new password against the same rules.
        Assert.True((await ResetAsync(kim, FakeDirectory.Ann, HelpdeskResetMode.Link)).Success);
        var token = LinkToken().Match((await _mailer.NextAsync()).TextBody).Groups[1].Value;
        var info = (await SendAsync(HelpdeskOperations.LinkCheck, new HelpdeskLinkRequest(token))).PayloadAs<HelpdeskLinkInfo>()!;
        Assert.Equal(24, info.Policy!.MinimumLength);

        var reset = (await ResetAsync(kim, FakeDirectory.Ann, HelpdeskResetMode.Generated)).PayloadAs<HelpdeskResetResult>()!;
        Assert.True(reset.Password!.Length >= 24, $"{reset.Password.Length} characters.");

        // A policy that can't be read falls back to the domain's rules, and says so in the event log.
        _directory.ResultantPolicyFailure = new InvalidOperationException("The DC is busy.");
        var fallback = (await SendAsync(HelpdeskOperations.PasswordRules, new HelpdeskUserRequest(kim, Id(FakeDirectory.Ann)))).PayloadAs<HelpdeskPasswordRules>()!;
        Assert.False(fallback.FineGrained);
        Assert.Contains(_logs.GetSnapshot(), record => record.Id.Id == 7580);
    }

    [Fact]
    public async Task Sensitive_actions_need_a_recent_sign_in_and_unlocking_does_not()
    {
        _policy["Helpdesk:VerificationLifetime"] = "01:00:00";
        var kim = await SignInAsync();
        await VerifyByCodeAsync(kim, FakeDirectory.LockedBob);

        _time.Advance(TimeSpan.FromMinutes(20));

        Assert.Equal(AdminErrorCodes.ReauthenticationRequired, (await ResetAsync(kim, FakeDirectory.LockedBob, HelpdeskResetMode.Generated)).ErrorCode);
        Assert.True((await UnlockAsync(kim, FakeDirectory.LockedBob)).Success);
    }

    [Fact]
    public async Task With_fresh_sign_ins_off_an_old_helpdesk_session_can_reset_passwords()
    {
        _policy["Helpdesk:VerificationLifetime"] = "01:00:00";
        _policy["Admin:ConfirmItsYou"] = "false";
        _policy.Remove("Admin:ConfirmHelpdesk");
        var kim = await SignInAsync();
        await VerifyByCodeAsync(kim, FakeDirectory.LockedBob);

        _time.Advance(TimeSpan.FromMinutes(40));

        Assert.True((await ResetAsync(kim, FakeDirectory.LockedBob, HelpdeskResetMode.Generated)).Success);
    }

    [Fact]
    public async Task One_helpdesk_users_code_and_wrong_tries_never_touch_anothers()
    {
        var kim = await SignInAsync();
        var lee = await SignInAsync("lee.helpdesk");
        Assert.True((await SendAsync(HelpdeskOperations.SendCode, new HelpdeskUserRequest(kim, Id(FakeDirectory.Ann)))).Success);
        var kimsCode = FakeMailer.CodeIn(await _mailer.NextAsync());

        Assert.True((await SendAsync(HelpdeskOperations.SendCode, new HelpdeskUserRequest(lee, Id(FakeDirectory.Ann)))).Success);
        for (var i = 0; i < 6; i++)
        {
            await SendAsync(HelpdeskOperations.CheckCode, new HelpdeskCodeRequest(lee, Id(FakeDirectory.Ann), "00000000"));
        }

        Assert.True((await SendAsync(HelpdeskOperations.CheckCode, new HelpdeskCodeRequest(kim, Id(FakeDirectory.Ann), kimsCode))).Success);
    }

    [Fact]
    public async Task A_change_that_meets_a_conflict_is_checked_again_before_it_is_tried_again()
    {
        var kim = await SignInAsync();
        await VerifyByCodeAsync(kim, FakeDirectory.LockedBob);
        _directory.NextChangeOutcome = AdminChangeOutcome.Conflict;
        _directory.OnForcedChange = () => _directory.Recovery[FakeDirectory.LockedBob.Summary.Sid] =
            ("bob@personal.example", 0, [FakeDirectory.DomainUsers, FakeDirectory.DomainAdmins]);

        var unlocked = await UnlockAsync(kim, FakeDirectory.LockedBob);

        Assert.Equal(HelpdeskErrorCodes.Protected, unlocked.ErrorCode);
        Assert.Single(Changes());
    }

    [Fact]
    public async Task Actions_have_an_hourly_limit_per_helpdesk_user_and_only_unlocking_may_skip_the_check()
    {
        _policy["Helpdesk:MaxActionsPerHour"] = "1";
        _policy["Helpdesk:UnlockVerification"] = "NotNeeded";
        var kim = await SignInAsync();

        Assert.True((await UnlockAsync(kim, FakeDirectory.LockedBob)).Success);
        Assert.Contains(_logs.GetSnapshot(), record => record.Id.Id == 7560 && record.Message.Contains("no check of the caller is needed", StringComparison.Ordinal));
        Assert.Equal(BrokerErrorCodes.Throttled, (await UnlockAsync(kim, FakeDirectory.LockedBob)).ErrorCode);
        Assert.Equal(HelpdeskErrorCodes.VerificationRequired, (await ResetAsync(kim, FakeDirectory.Ann, HelpdeskResetMode.Generated)).ErrorCode);
    }

    [Fact]
    public async Task Caller_checks_have_an_hourly_limit_per_helpdesk_user()
    {
        _policy["Helpdesk:MaxVerificationsPerHour"] = "2";
        var kim = await SignInAsync();
        Task<BrokerResponse> WrongAsync() => SendAsync(HelpdeskOperations.CheckCode, new HelpdeskCodeRequest(kim, Id(FakeDirectory.Ann), "12345678"));

        Assert.Equal(HelpdeskErrorCodes.WrongCode, (await WrongAsync()).ErrorCode);
        Assert.Equal(HelpdeskErrorCodes.WrongCode, (await WrongAsync()).ErrorCode);
        Assert.Equal(BrokerErrorCodes.Throttled, (await WrongAsync()).ErrorCode);
        _time.Advance(TimeSpan.FromHours(1));
        Assert.Equal(HelpdeskErrorCodes.WrongCode, (await WrongAsync()).ErrorCode);
    }

    [Fact]
    public async Task Direct_LDAP_mode_keeps_the_helpdesk_closed_unless_the_policy_allows_it()
    {
        _directory.ActsAsUser = false;
        var kim = await SignInAsync();

        Assert.False((await SendAsync(HelpdeskOperations.Capabilities, kim)).PayloadAs<HelpdeskCapabilities>()!.Enabled);
        Assert.Equal(HelpdeskErrorCodes.Disabled, (await SendAsync(HelpdeskOperations.Search, new HelpdeskSearchRequest(kim, null))).ErrorCode);

        _policy["Helpdesk:AllowDirectLdap"] = "true";
        _broker = null;
        var allowed = await SignInAsync();
        Assert.True((await SendAsync(HelpdeskOperations.Search, new HelpdeskSearchRequest(allowed, null))).Success);
    }

    [Theory]
    [InlineData("Helpdesk:Groups:0", null)]
    [InlineData("Helpdesk:ProfileFields:0", "unicodePwd")]
    [InlineData("Helpdesk:SetPasswordLinkAddress", "http://passwords.example.test")]
    [InlineData("Helpdesk:VerifyByEmailCode", "false")]
    [InlineData("Helpdesk:PasswordResetVerification", "NotNeeded")]
    public async Task Settings_that_break_the_rules_refuse_the_helpdesk(string key, string? value)
    {
        _policy[key] = value;
        if (key == "Helpdesk:VerifyByEmailCode")
        {
            _policy["Helpdesk:VerifyByAuthenticator"] = "false";
        }

        if (value is null)
        {
            _policy.Remove(key);
        }

        var kim = await SignInAsync();

        await TestBroker.RefusedForBrokenRulesAsync(() => SendAsync(HelpdeskOperations.Search, new HelpdeskSearchRequest(kim, null)));
    }

    [GeneratedRegex(@"https://\S+#(h1\.[A-Za-z0-9_-]+)")]
    private static partial Regex LinkToken();

    [Theory]
    [InlineData(HelpdeskOperations.ResetPassword)]
    [InlineData(HelpdeskOperations.Unlock)]
    [InlineData(HelpdeskOperations.ClearQuestions)]
    [InlineData(HelpdeskOperations.ResetAuthenticator)]
    [InlineData(HelpdeskOperations.RemovePasskeys)]
    public async Task Helpdesk_changes_wait_for_other_directory_changes(string operation)
    {
        // Another change holds the lock, and this request may wait no time at all for it.
        IDisposable? held = null;
        var broker = TestBroker.Create(_directory, _time, policy: _policy, built: provider =>
            held = provider.GetService(typeof(Ship.Broker.Core.Operations.DirectoryWriteLock)) is Ship.Broker.Core.Operations.DirectoryWriteLock writes
                ? writes.TryEnterAsync(TimeSpan.Zero, TestContext.Current.CancellationToken).GetAwaiter().GetResult()
                : null);
        var now = _time.GetUtcNow();

        var response = await broker.HandleAsync(new BrokerRequest(Guid.NewGuid(), operation, now, now, null), TestContext.Current.CancellationToken);

        Assert.NotNull(held);
        Assert.Equal(BrokerErrorCodes.Busy, response.ErrorCode);
        held.Dispose();
    }
}
