using System.Text.Json;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Testing;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Time.Testing;
using Ship.Broker.Core;
using Ship.Broker.Core.Admin;
using Ship.Broker.Core.Mail;
using Ship.Broker.Core.Notifications;
using Ship.Channel;

namespace Ship.Tests.Broker;

public sealed class NotificationTests : IDisposable
{
    private const string NewPassword = "Brand-New-Secret-42";
    private const string Ip = "203.0.113.7";
    private const string Portal = "https://passwords.example.test";
    private const string Staff = "OU=Staff,DC=example,DC=test";

    private readonly FakeTimeProvider _time = TestBroker.Clock();
    private readonly FakeDirectory _directory = new();
    private readonly FakeLogCollector _logs = new();
    private readonly FakeMailer _mailer = new();
    private readonly InMemoryReminderStateStore _state = new();
    private readonly CancellationTokenSource _stop = new();
    private readonly Dictionary<string, string?> _policy = new()
    {
        ["Admin:Group"] = FakeDirectory.AdminGroup,
        ["Notifications:PortalAddress"] = Portal,
        ["Notifications:ReminderOus:0"] = Staff,
    };

    private IServiceProvider? _services;
    private IBrokerRequestHandler? _broker;

    private IBrokerRequestHandler Broker => _broker ??= TestBroker.Create(_directory, _time, policy: _policy, logs: _logs, services: services =>
    {
        services.AddSingleton<IBrokerMailer>(_mailer);
        services.AddSingleton<IReminderStateStore>(_state);
    }, built: provider => _services = provider);

    private T Service<T>()
        where T : notnull
    {
        _ = Broker;
        return _services!.GetRequiredService<T>();
    }

    private void StartWorker() => _ = Service<NotificationWorker>().RunAsync(_stop.Token);

    /// <summary>A request the way the portal sends one on someone's behalf: with the browser's address.</summary>
    private Task<BrokerResponse> SendFromAsync(string operation, object payload, string? address = Ip)
    {
        var now = _time.GetUtcNow();
        return Broker.HandleAsync(
            new BrokerRequest(Guid.NewGuid(), operation, now, now.AddSeconds(30), JsonSerializer.SerializeToElement(payload, ChannelProtocol.JsonOptions), address),
            TestContext.Current.CancellationToken);
    }

    private void EnableReminders(params string[] days)
    {
        _policy["Notifications:RemindersEnabled"] = "true";
        _policy["Notifications:RemindersPerMinute"] = "600";
        for (var i = 0; i < days.Length; i++)
        {
            _policy[$"Notifications:ReminderDays:{i}"] = days[i];
        }
    }

    private async Task<ReminderSummary?> RunRemindersAsync() =>
        await WhileAdvancingAsync(Service<ExpiryReminders>().RunAsync(ReminderTrigger.Settings, TestContext.Current.CancellationToken));

    /// <summary>Moves the clock along (in bigger steps than <see cref="TestBroker.AdvanceUntilDoneAsync"/>) until <paramref name="task"/> is done waiting on it.</summary>
    private async Task<T> WhileAdvancingAsync<T>(Task<T> task)
    {
        await WhileAdvancingAsync((Task)task);
        return await task;
    }

    /// <summary>Waits for event <paramref name="id"/>: the worker logs a notice as sent only after the mailer took it.</summary>
    private async Task WaitForLogAsync(int id)
    {
        for (var i = 0; i < 500 && !_logs.GetSnapshot().Any(record => record.Id.Id == id); i++)
        {
            await Task.Delay(10, TestContext.Current.CancellationToken);
        }

        Assert.Contains(_logs.GetSnapshot(), record => record.Id.Id == id);
    }

    private async Task WhileAdvancingAsync(Task task)
    {
        for (var i = 0; i < 2000 && !task.IsCompleted; i++)
        {
            await Task.Delay(1, TestContext.Current.CancellationToken);
            _time.Advance(TimeSpan.FromSeconds(5));
        }

        await task;
    }

    public void Dispose()
    {
        _stop.Cancel();
        _stop.Dispose();
    }

    [Fact]
    public async Task A_password_change_tells_the_owner_when_and_from_where_without_the_password()
    {
        StartWorker();

        var changed = await SendFromAsync(BrokerOperations.ChangePassword, new PasswordChangeRequest("jordan.langley", FakeDirectory.Password, NewPassword));
        var mail = await _mailer.NextAsync();

        Assert.True(changed.Success, changed.ErrorMessage);
        Assert.Equal(FakeDirectory.JordanRecoveryEmail, mail.To);
        Assert.Equal("Your password was changed", mail.Subject);
        Assert.Contains("jordan.langley was changed on 2026-12-17 12:00 UTC from 203.0.113.7.", mail.TextBody, StringComparison.Ordinal);
        Assert.Contains($"{Portal}/forgot", mail.TextBody, StringComparison.Ordinal);
        Assert.Contains($"{Portal}/secure-account?t=w1.", mail.TextBody, StringComparison.Ordinal);
        Assert.Contains($"href=\"{Portal}/secure-account?t=w1.", mail.HtmlBody, StringComparison.Ordinal);
        Assert.DoesNotContain(NewPassword, mail.TextBody + mail.HtmlBody, StringComparison.Ordinal);
        await WaitForLogAsync(6200);
    }

    [Theory]
    [InlineData("PasswordChanged", "false", null)]
    [InlineData("ReminderDays:0", "ninety", 6204)]
    public async Task Notices_turned_off_or_an_unusable_section_send_nothing_and_never_fail_the_change(string setting, string value, int? eventId)
    {
        _policy["Notifications:" + setting] = value;
        StartWorker();

        var changed = await SendFromAsync(BrokerOperations.ChangePassword, new PasswordChangeRequest("jordan.langley", FakeDirectory.Password, NewPassword));

        Assert.True(changed.Success, changed.ErrorMessage);
        Assert.Equal(0, await _mailer.CountAfterSettlingAsync());
        if (eventId is { } id)
        {
            Assert.Contains(_logs.GetSnapshot(), record => record.Id.Id == id);
        }
    }

    [Fact]
    public async Task An_unlock_by_an_admin_names_the_admin_but_not_where_they_were()
    {
        var bob = FakeDirectory.LockedBob.Summary;
        _directory.Replace(new DirectoryAccount(bob.Sid, bob.SamAccountName, bob.UserPrincipalName, bob.DisplayName, "CN=Bob Locked," + Staff, true));
        _directory.Recovery[bob.Sid] = ("bob@personal.example", 0, [FakeDirectory.DomainUsers]);
        StartWorker();
        var session = await Broker.SignInAsync(_time);

        var unlocked = await SendFromAsync(AdminOperations.Unlock, new AdminUserRequest(session, bob.Id.ToString("D")));
        var mail = await _mailer.NextAsync();

        Assert.True(unlocked.Success, unlocked.ErrorMessage);
        Assert.Equal("bob@personal.example", mail.To);
        Assert.Equal("Your account was unlocked", mail.Subject);
        Assert.Contains("by an administrator (Jordan Langley)", mail.TextBody, StringComparison.Ordinal);
        Assert.DoesNotContain(Ip, mail.TextBody, StringComparison.Ordinal);
    }

    [Fact]
    public async Task An_unlock_through_recovery_says_where_it_came_from()
    {
        await Service<SecurityNoticeSender>().SendAsync(
            new SecurityNotice(SecurityEvent.AccountUnlocked, FakeDirectory.Jordan.Sid, "jordan.langley", _time.GetUtcNow(), Ip), TestContext.Current.CancellationToken);

        Assert.Contains($"from {Ip}", Assert.Single(_mailer.Sent).TextBody, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Helpdesk_notices_name_the_helpdesk_user_and_a_used_link_says_where_from()
    {
        var at = _time.GetUtcNow();

        await Service<SecurityNoticeSender>().SendAsync(
            new SecurityNotice(SecurityEvent.PasswordReset, FakeDirectory.Jordan.Sid, "jordan.langley", at, Admin: "Kim Helpdesk", ByHelpdesk: true), TestContext.Current.CancellationToken);
        await Service<SecurityNoticeSender>().SendAsync(
            new SecurityNotice(SecurityEvent.PasswordSetWithLink, FakeDirectory.Jordan.Sid, "jordan.langley", at, Ip, "Kim Helpdesk", ByHelpdesk: true), TestContext.Current.CancellationToken);

        var sent = _mailer.Sent.ToList();
        var (reset, linked) = (sent[0], sent[1]);
        Assert.Equal("Your password was reset", reset.Subject);
        Assert.Contains("jordan.langley was reset on 2026-12-17 12:00 UTC by the helpdesk (Kim Helpdesk).", reset.TextBody, StringComparison.Ordinal);
        Assert.Contains("contact your administrator", reset.TextBody, StringComparison.Ordinal);
        Assert.Equal("Your password was set", linked.Subject);
        Assert.Contains($"jordan.langley was set on 2026-12-17 12:00 UTC from {Ip} with a set-password link the helpdesk (Kim Helpdesk) sent.", linked.TextBody, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_lockout_is_told_once_with_a_link_to_unlock()
    {
        var account = _directory.Add("-1300", "pat.locked", "pat@personal.example");
        var lockouts = Service<LockoutNotices>();
        StartWorker();
        _directory.Lockouts.Add(new LockedAccount(account.Sid, account.SamAccountName, _time.GetUtcNow()));

        await lockouts.CheckAsync(TestContext.Current.CancellationToken);
        var mail = await _mailer.NextAsync();
        _time.Advance(TimeSpan.FromMinutes(1));
        await lockouts.CheckAsync(TestContext.Current.CancellationToken);

        Assert.Equal(("pat@personal.example", "Your account was locked"), (mail.To, mail.Subject));
        Assert.Contains($"{Portal}/forgot?for=unlock", mail.TextBody, StringComparison.Ordinal);
        Assert.Single(_logs.GetSnapshot(), record => record.Id.Id == 6207);
    }

    [Fact]
    public async Task Someone_locked_out_again_after_an_hour_is_told_again()
    {
        var account = _directory.Add("-1301", "sam.locked", "sam@personal.example");
        var lockouts = Service<LockoutNotices>();
        void Lock() => _directory.Lockouts.Add(new LockedAccount(account.Sid, account.SamAccountName, _time.GetUtcNow()));

        Lock();
        await lockouts.CheckAsync(TestContext.Current.CancellationToken);
        _time.Advance(TimeSpan.FromMinutes(30));
        Lock();
        await lockouts.CheckAsync(TestContext.Current.CancellationToken);
        _time.Advance(TimeSpan.FromMinutes(31));
        Lock();
        await lockouts.CheckAsync(TestContext.Current.CancellationToken);

        Assert.Equal(2, _logs.GetSnapshot().Count(record => record.Id.Id == 6207));
    }

    [Fact]
    public async Task A_spray_past_one_checks_limit_is_told_over_the_following_checks()
    {
        var lockouts = Service<LockoutNotices>();
        for (var i = 0; i < LockoutNotices.MaxPerCheck + 5; i++)
        {
            _directory.Lockouts.Add(new LockedAccount($"S-1-5-21-100-200-300-{5000 + i}", $"user{i}", _time.GetUtcNow()));
        }

        await lockouts.CheckAsync(TestContext.Current.CancellationToken);
        var first = _logs.GetSnapshot().Count(record => record.Id.Id == 6207);
        _time.Advance(TimeSpan.FromMinutes(1));
        await lockouts.CheckAsync(TestContext.Current.CancellationToken);

        Assert.Equal((LockoutNotices.MaxPerCheck, LockoutNotices.MaxPerCheck + 5), (first, _logs.GetSnapshot().Count(record => record.Id.Id == 6207)));
    }

    [Fact]
    public void A_policy_that_turned_new_browser_notices_off_keeps_them_off()
    {
        _policy["Notifications:NewSignIn"] = "false";

        Assert.False(Service<IOptionsMonitor<NotificationsPolicy>>().CurrentValue.IsOn(SecurityEvent.NewSignIn));
        Assert.True(new NotificationsPolicy().IsOn(SecurityEvent.NewSignIn));
    }

    [Fact]
    public async Task Lockouts_from_before_the_broker_started_are_never_asked_for()
    {
        var lockouts = Service<LockoutNotices>();
        var started = _time.GetUtcNow();

        await lockouts.CheckAsync(TestContext.Current.CancellationToken);

        Assert.All(_directory.LockoutSearches, since => Assert.True(since >= started));
    }

    [Fact]
    public async Task With_lockout_notices_off_the_directory_is_not_asked()
    {
        _policy["Notifications:AccountLocked"] = "false";

        await Service<LockoutNotices>().CheckAsync(TestContext.Current.CancellationToken);

        Assert.Empty(_directory.LockoutSearches);
    }

    [Fact]
    public async Task A_sign_in_from_a_new_browser_names_only_the_browser_and_system()
    {
        _policy["Notifications:NewSignIn"] = "true";
        StartWorker();
        var session = await Broker.SignInAsync(_time);

        var told = await SendFromAsync(NotificationOperations.NewSignIn,
            new NewSignInNoticeRequest(session, "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0 Safari/537.36 Edg/131.0 <a href=evil>"));
        var forged = await SendFromAsync(NotificationOperations.NewSignIn, new NewSignInNoticeRequest(new SessionRequest("t1.forged.x", TestBroker.PortalSession), "Firefox/1"));
        var malformed = await SendFromAsync(NotificationOperations.NewSignIn, new NewSignInNoticeRequest(session, "Firefox\n/1"));
        var mail = await _mailer.NextAsync();

        Assert.True(told.Success, told.ErrorMessage);
        Assert.Equal(BrokerErrorCodes.InvalidSession, forged.ErrorCode);
        Assert.Equal(BrokerErrorCodes.InvalidRequest, malformed.ErrorCode);
        Assert.Equal("New sign-in to your account", mail.Subject);
        Assert.Contains("from 203.0.113.7 with a browser it hasn't been used with before (Edge on Windows).", mail.TextBody, StringComparison.Ordinal);
        Assert.DoesNotContain("evil", mail.TextBody + mail.HtmlBody, StringComparison.Ordinal);
        Assert.Equal(1, await _mailer.CountAfterSettlingAsync(1));
    }

    [Theory]
    [InlineData("not-an-address")]
    [InlineData("1")]
    [InlineData(" 203.0.113.7")]
    [InlineData("203.0.113.7\nBcc: someone")]
    public async Task A_request_whose_client_address_isnt_one_is_refused_before_anything_else(string address)
    {
        var refused = await SendFromAsync(BrokerOperations.ChangePassword, new PasswordChangeRequest("jordan.langley", FakeDirectory.Password, NewPassword), address);
        var fine = await SendFromAsync(BrokerOperations.Ping, new { }, "2001:db8::1");

        Assert.Equal(BrokerErrorCodes.InvalidRequest, refused.ErrorCode);
        Assert.Equal(0, _directory.PasswordChecks);
        Assert.True(fine.Success, fine.ErrorMessage);
    }

    [Fact]
    public async Task A_new_recovery_email_isnt_announced_to_itself_and_a_new_phone_goes_to_every_address()
    {
        _policy["Notifications:SendTo"] = "Both";
        _policy["Profile:NotifyPreviousRecoveryEmail"] = "false";
        _directory.Mail[FakeDirectory.Jordan.Sid] = "jordan@work.example";
        StartWorker();
        var session = await Broker.SignInAsync(_time);

        var email = await SendFromAsync(ProfileOperations.Update, new ProfileUpdateRequest(session, new Dictionary<string, string?> { [ProfileAttributes.RecoveryEmail] = "jordan@new.example" }));
        var first = await _mailer.NextAsync();
        var phone = await SendFromAsync(ProfileOperations.Update, new ProfileUpdateRequest(session, new Dictionary<string, string?> { [ProfileAttributes.Mobile] = "+1 555 0199" }));
        var phoneMails = new[] { await _mailer.NextAsync(), await _mailer.NextAsync() };

        Assert.True(email.Success && phone.Success);
        Assert.Equal(("jordan@work.example", "Your recovery email was changed"), (first.To, first.Subject));
        Assert.Equal(["jordan@new.example", "jordan@work.example"], phoneMails.Select(mail => mail.To).Order());
        Assert.All(phoneMails, mail => Assert.DoesNotContain("0199", mail.TextBody, StringComparison.Ordinal));
        Assert.Equal(3, await _mailer.CountAfterSettlingAsync(3));
    }

    [Fact]
    public async Task Wasnt_me_links_stay_in_emails_while_the_Notifications_section_cant_be_used()
    {
        _policy["Notifications:ReminderDays:0"] = "ninety";
        var session = await Broker.SignInAsync(_time);

        var changed = await SendFromAsync(ProfileOperations.Update, new ProfileUpdateRequest(session, new Dictionary<string, string?> { [ProfileAttributes.RecoveryEmail] = "jordan@new.example" }));
        var mail = await _mailer.NextAsync();

        Assert.True(changed.Success, changed.ErrorMessage);
        Assert.Equal((FakeDirectory.JordanRecoveryEmail, "Your recovery email was changed"), (mail.To, mail.Subject));
        Assert.Contains($"{Portal}/secure-account?t=w1.", mail.TextBody, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_partly_saved_profile_change_announces_only_what_was_saved()
    {
        _policy["Profile:BrokerWritableAttributes:0"] = ProfileAttributes.RecoveryEmail;
        _directory.UserWritable.Remove(ProfileAttributes.RecoveryEmail);
        _directory.BrokerLacksRights = true;
        StartWorker();
        var session = await Broker.SignInAsync(_time);

        var changed = await SendFromAsync(ProfileOperations.Update, new ProfileUpdateRequest(session, new Dictionary<string, string?>
        {
            [ProfileAttributes.RecoveryEmail] = "jordan@new.example",
            [ProfileAttributes.Mobile] = "+1 555 0199",
        }));
        var mail = await _mailer.NextAsync();

        Assert.Equal(ProfileErrorCodes.PartlySaved, changed.ErrorCode);
        Assert.Equal("Your mobile phone number was changed", mail.Subject);
        Assert.Equal(1, await _mailer.CountAfterSettlingAsync(1));
    }

    [Fact]
    public async Task A_changed_recovery_email_goes_to_the_accounts_email_when_that_is_the_fallback()
    {
        _policy["Notifications:SendTo"] = "RecoveryEmailOrMail";
        _directory.Mail[FakeDirectory.Jordan.Sid] = "jordan@work.example";
        var notice = new SecurityNotice(SecurityEvent.RecoveryEmailChanged, FakeDirectory.Jordan.Sid, "jordan.langley", _time.GetUtcNow(), Ip);

        await Service<SecurityNoticeSender>().SendAsync(notice, TestContext.Current.CancellationToken);

        Assert.Equal("jordan@work.example", Assert.Single(_mailer.Sent).To);
    }

    [Fact]
    public async Task A_notice_that_keeps_failing_is_tried_three_times_then_dropped()
    {
        var attempts = 0;
        _mailer.SignIn = () => attempts++;
        _mailer.Failure = new IOException("The mail server said no.");
        var notice = new SecurityNotice(SecurityEvent.PasswordChanged, FakeDirectory.Jordan.Sid, "jordan.langley", _time.GetUtcNow());

        await WhileAdvancingAsync(Service<SecurityNoticeSender>().SendAsync(notice, TestContext.Current.CancellationToken));

        Assert.Equal(3, attempts);
        Assert.Contains(_logs.GetSnapshot(), record => record.Id.Id == 6202);
    }

    [Fact]
    public async Task One_account_gets_a_limited_number_of_notices_an_hour()
    {
        var sender = Service<SecurityNoticeSender>();
        var notice = new SecurityNotice(SecurityEvent.SecurityQuestionsSaved, FakeDirectory.Jordan.Sid, "jordan.langley", _time.GetUtcNow());

        for (var i = 0; i <= SecurityNoticeSender.PerAccount; i++)
        {
            await sender.SendAsync(notice, TestContext.Current.CancellationToken);
        }

        Assert.Equal(SecurityNoticeSender.PerAccount, _mailer.Sent.Count);
        _time.Advance(TimeSpan.FromHours(1));
        await sender.SendAsync(notice, TestContext.Current.CancellationToken);
        Assert.Equal(SecurityNoticeSender.PerAccount + 1, _mailer.Sent.Count);
    }

    [Fact]
    public async Task Reminders_go_only_to_people_whose_password_expires_soon_and_who_may_get_one()
    {
        EnableReminders("14", "7", "3", "1");
        var now = _time.GetUtcNow();
        _directory.AddExpiring("3001", "due.soon", now.AddDays(2.5));
        _directory.AddExpiring("3002", "due.later", now.AddDays(30));
        _directory.AddExpiring("3003", "turned.off", now.AddDays(2), enabled: false);
        _directory.AddExpiring("3004", "elsewhere", now.AddDays(2), container: "OU=Other,DC=example,DC=test");
        _directory.AddExpiring("3005", "never.expires", now.AddDays(2), change: candidate => candidate with { NeverExpires = true });
        _directory.AddExpiring("3006", "smart.card", now.AddDays(2), change: candidate => candidate with { SmartcardRequired = true });
        _directory.AddExpiring("3007", "must.change", now.AddDays(2), change: candidate => candidate with { MustChange = true });
        _directory.AddExpiring("3008", "no.address", now.AddDays(2), change: candidate => candidate with { RecoveryEmail = null });
        _directory.AddExpiring("3009", "unknown.date", now.AddDays(2), change: candidate => candidate with { PasswordLastSet = null });
        _directory.AddExpiring("500", "Administrator", now.AddDays(2));

        var preview = await Service<ExpiryReminders>().PreviewAsync(TestContext.Current.CancellationToken);
        var summary = await RunRemindersAsync();
        var mail = Assert.Single(_mailer.Sent);

        Assert.Equal(["due.soon (due.soon): expires in 3 days, on 2026-12-20 00:00 UTC, to d***@personal.example"], preview.Lines);
        Assert.Equal(new ReminderSummary(1, 0, 0, 0, 1, 9, false, false), summary);
        Assert.Equal("due.soon@personal.example", mail.To);
        Assert.Equal("Your password expires in 3 days", mail.Subject);
        Assert.Contains($"{Portal}/password", mail.TextBody, StringComparison.Ordinal);
        Assert.Contains($"<a href=\"{Portal}/password\"", mail.HtmlBody, StringComparison.Ordinal);
        Assert.All(_directory.ExpirySearches, search => Assert.Equal([Staff], search.Ous));
    }

    [Fact]
    public async Task Each_reminder_goes_once_per_password_and_number_of_days()
    {
        EnableReminders("7", "3");
        var candidate = _directory.AddExpiring("3001", "due.soon", _time.GetUtcNow().AddDays(5));

        Assert.Equal(1, (await RunRemindersAsync())!.Sent);
        Assert.Equal(1, (await RunRemindersAsync())!.AlreadySent);
        _time.Advance(TimeSpan.FromDays(2.5));
        Assert.Equal(1, (await RunRemindersAsync())!.Sent);
        _directory.Expiries[0] = candidate with { PasswordLastSet = _time.GetUtcNow(), PasswordExpires = _time.GetUtcNow().AddDays(1) };
        Assert.Equal(1, (await RunRemindersAsync())!.Sent);

        Assert.Equal(["Your password expires in 5 days", "Your password expires in 3 days", "Your password expires within a day"], _mailer.Sent.Select(mail => mail.Subject));
    }

    [Fact]
    public async Task Only_members_of_the_reminder_groups_get_one_and_a_missing_group_stops_them_all()
    {
        EnableReminders("7");
        const string groupSid = "S-1-5-21-100-200-300-4000";
        _directory.GroupSids["Password reminders"] = groupSid;
        _policy["Notifications:ReminderGroups:0"] = "Password reminders";
        var now = _time.GetUtcNow();
        _directory.AddExpiring("3001", "member", now.AddDays(2), groups: [FakeDirectory.DomainUsers, groupSid]);
        _directory.AddExpiring("3002", "outsider", now.AddDays(2), groups: [FakeDirectory.DomainUsers]);
        _directory.AddExpiring("3003", "unknown.groups", now.AddDays(2), change: candidate => candidate with { GroupSids = null });

        var members = await RunRemindersAsync();
        _directory.GroupSids.Remove("Password reminders");
        var missing = await RunRemindersAsync();

        Assert.Equal(1, members!.Sent);
        Assert.Equal("member@personal.example", Assert.Single(_mailer.Sent).To);
        Assert.True(_directory.ExpirySearches[0].WithGroups);
        Assert.Null(missing);
        Assert.Contains(_logs.GetSnapshot(), record => record.Id.Id == 6212 && record.Message.Contains("'Password reminders' wasn't found", StringComparison.Ordinal));
    }

    [Fact]
    public async Task The_limit_per_run_counts_only_people_who_are_due_soonest_first()
    {
        EnableReminders("7");
        _policy["Notifications:MaxRemindersPerRun"] = "2";
        var now = _time.GetUtcNow();
        for (var i = 0; i < 4; i++)
        {
            _directory.AddExpiring($"310{i}", $"disabled.{i}", now.AddHours(1), enabled: false);
        }

        _directory.AddExpiring("3201", "third", now.AddDays(6));
        _directory.AddExpiring("3202", "first", now.AddDays(1));
        _directory.AddExpiring("3203", "second", now.AddDays(3));

        var summary = await RunRemindersAsync();

        Assert.Equal((2, 1), (summary!.Sent, summary.Left));
        Assert.Equal(["first@personal.example", "second@personal.example"], _mailer.Sent.Select(mail => mail.To));
    }

    [Fact]
    public async Task Nothing_is_sent_while_the_record_of_sent_reminders_cant_be_read()
    {
        EnableReminders("7");
        _directory.AddExpiring("3001", "due.soon", _time.GetUtcNow().AddDays(2));
        _state.Write("""{ "Sent": { "not-a-sid": { "PasswordLastSet": "2026-01-01T00:00:00+00:00", "Days": 7, "SentAt": "2026-01-01T00:00:00+00:00" } } }""");

        Assert.Null(await RunRemindersAsync());
        Assert.Empty(_mailer.Sent);
        Assert.Contains(_logs.GetSnapshot(), record => record.Id.Id == 6213);
        Assert.Contains("not-a-sid", _state.Read(), StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_run_stops_when_mail_keeps_failing_and_tries_them_again_next_time()
    {
        EnableReminders("7");
        for (var i = 0; i < 5; i++)
        {
            _directory.AddExpiring($"320{i}", $"person.{i}", _time.GetUtcNow().AddDays(2 + i));
        }

        _mailer.Failure = new IOException("The mail server said no.");
        var failed = await RunRemindersAsync();
        _mailer.Failure = null;
        var retried = await RunRemindersAsync();

        Assert.Equal((0, 3, 2, true), (failed!.Sent, failed.Failed, failed.Left, failed.StoppedEarly));
        Assert.Equal(5, retried!.Sent);
        Assert.Contains(_logs.GetSnapshot(), record => record.Id.Id == 6218);
    }

    [Fact]
    public async Task A_record_that_cant_be_saved_stops_reminders_until_it_is_so_none_go_out_twice()
    {
        EnableReminders("7");
        _directory.AddExpiring("3001", "first", _time.GetUtcNow().AddDays(2));
        _ = Broker;
        var store = new FlakyStateStore { FailWrites = true };
        var reminders = new ExpiryReminders(
            _directory, _services!.GetRequiredService<Microsoft.Extensions.Options.IOptionsMonitor<NotificationsPolicy>>(), store, _mailer, Service<MailComposer>(), _time,
            Microsoft.Extensions.Logging.Abstractions.NullLogger<ExpiryReminders>.Instance);

        var notSaved = await WhileAdvancingAsync(reminders.RunAsync(ReminderTrigger.Settings, TestContext.Current.CancellationToken));
        _directory.AddExpiring("3002", "second", _time.GetUtcNow().AddDays(3));
        var refused = await WhileAdvancingAsync(reminders.RunAsync(ReminderTrigger.Settings, TestContext.Current.CancellationToken));
        store.FailWrites = false;
        var next = await WhileAdvancingAsync(reminders.RunAsync(ReminderTrigger.Settings, TestContext.Current.CancellationToken));

        Assert.Equal((1, true), (notSaved!.Sent, notSaved.NotSaved));
        Assert.Null(refused);
        Assert.Equal((1, 1, false), (next!.AlreadySent, next.Sent, next.NotSaved));
        Assert.Equal(["first@personal.example", "second@personal.example"], _mailer.Sent.Select(mail => mail.To));
    }

    [Theory]
    [InlineData("{}")]
    [InlineData("""{ "lastRun": "2026-12-17" }""")]
    [InlineData("""{ "sent": { "S-1-5-21-1-2-3-4000": { "passwordLastSet": "2026-01-01T00:00:00+00:00", "days": 7, "sentAt": "2026-01-01T00:00:00+00:00", "to": ["someone@example.test"] } } }""")]
    public void A_record_of_sent_reminders_that_ship_didnt_write_is_unreadable(string text) =>
        Assert.Throws<FormatException>(() => ReminderState.Parse(text));

    [Fact]
    public async Task A_reminder_is_written_when_it_goes_out_and_none_go_out_after_the_password_expired()
    {
        EnableReminders("7");
        _policy["Notifications:RemindersPerMinute"] = "1";
        var now = _time.GetUtcNow();
        _directory.AddExpiring("3001", "first", now.AddSeconds(20));
        _directory.AddExpiring("3002", "expires.meanwhile", now.AddSeconds(40));
        _directory.AddExpiring("3003", "tomorrow", now.AddDays(1).AddSeconds(30));

        var summary = await RunRemindersAsync();

        Assert.Equal((2, 1, 0), (summary!.Sent, summary.Expired, summary.Left));
        Assert.Equal(["first@personal.example", "tomorrow@personal.example"], _mailer.Sent.Select(mail => mail.To));
        Assert.All(_mailer.Sent, mail => Assert.Equal("Your password expires within a day", mail.Subject));
    }

    [Fact]
    public async Task A_password_that_expires_before_the_second_address_had_its_turn_counts_as_expired()
    {
        EnableReminders("7");
        _policy["Notifications:SendTo"] = "Both";
        _policy["Notifications:RemindersPerMinute"] = "1";
        _directory.AddExpiring("3001", "both", _time.GetUtcNow().AddSeconds(30), change: candidate => candidate with { Mail = "both@work.example" });

        var summary = await RunRemindersAsync();

        Assert.Equal((0, 0, 1), (summary!.Sent, summary.PartlySent, summary.Expired));
        Assert.Equal("both@personal.example", Assert.Single(_mailer.Sent).To);
    }

    [Fact]
    public void A_record_of_many_addresses_for_one_reminder_stays_readable()
    {
        var state = new ReminderState();
        for (var i = 0; i < 20; i++)
        {
            state.Record("S-1-5-21-1-2-3-4000", _time.GetUtcNow().AddDays(-80), 7, $"person{i}@example.test", _time.GetUtcNow());
        }

        var read = ReminderState.Parse(state.ToJson());

        Assert.Equal(["person0@example.test"], read.Missing("S-1-5-21-1-2-3-4000", _time.GetUtcNow().AddDays(-80), 7, ["person19@example.test", "person0@example.test"]));
    }

    [Fact]
    public async Task With_both_addresses_each_email_waits_its_turn_and_only_the_one_that_failed_is_sent_again()
    {
        EnableReminders("7");
        _policy["Notifications:SendTo"] = "Both";
        _policy["Notifications:RemindersPerMinute"] = "1";
        _directory.AddExpiring("3001", "both", _time.GetUtcNow().AddDays(2), change: candidate => candidate with { Mail = "both@work.example" });
        var tries = new List<DateTimeOffset>();
        _mailer.SignIn = () => tries.Add(_time.GetUtcNow());
        _mailer.Refuses = mail => mail.To == "both@work.example";

        var first = await RunRemindersAsync();
        var firstTries = tries.Count;
        _mailer.Refuses = null;
        var second = await RunRemindersAsync();
        var third = await RunRemindersAsync();

        Assert.Equal((0, 1, 0, 0), (first!.Sent, first.PartlySent, first.Failed, first.Left));
        Assert.Equal((4, 5), (firstTries, tries.Count));
        Assert.All(tries.Zip(tries.Skip(1)), pair => Assert.True(pair.Second - pair.First >= TimeSpan.FromMinutes(1), $"{pair.First:O} then {pair.Second:O}"));
        Assert.Contains(_logs.GetSnapshot(), record => record.Id.Id == 6221);
        Assert.Equal((1, 0), (second!.Sent, second.AlreadySent));
        Assert.Equal((0, 1), (third!.Sent, third.AlreadySent));
        Assert.Equal(["both@personal.example", "both@work.example"], _mailer.Sent.Select(mail => mail.To));
    }

    private sealed class FlakyStateStore : IReminderStateStore
    {
        private readonly InMemoryReminderStateStore _inner = new();

        public bool FailWrites { get; set; }

        public string? Read() => _inner.Read();

        public void Write(string text)
        {
            if (FailWrites)
            {
                throw new IOException("The disk is full.");
            }

            _inner.Write(text);
        }
    }

    [Fact]
    public async Task Reminders_already_sent_stay_on_record_when_the_host_stops_during_a_run()
    {
        EnableReminders("7");
        _policy["Notifications:RemindersPerMinute"] = "1";
        for (var i = 0; i < 3; i++)
        {
            _directory.AddExpiring($"320{i}", $"person.{i}", _time.GetUtcNow().AddDays(2 + i));
        }

        using var stop = new CancellationTokenSource();
        var run = Service<ExpiryReminders>().RunAsync(ReminderTrigger.Schedule, stop.Token);
        await _mailer.NextAsync();
        await stop.CancelAsync();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => run);
        var next = await RunRemindersAsync();

        Assert.Equal((1, 2), (next!.AlreadySent, next.Sent));
        Assert.Contains("\"lastRun\":\"2026-12-17\"", _state.Read(), StringComparison.Ordinal);
    }

    [Fact]
    public async Task The_daily_run_is_due_once_a_day_after_its_time_even_across_a_restart()
    {
        EnableReminders("7");
        _policy["Notifications:ReminderTime"] = "13:30";
        var reminders = Service<ExpiryReminders>();

        Assert.False(reminders.IsDue(_time.GetUtcNow()));
        _time.Advance(TimeSpan.FromHours(2));
        Assert.True(reminders.IsDue(_time.GetUtcNow()));
        await reminders.RunAsync(ReminderTrigger.Schedule, TestContext.Current.CancellationToken);
        Assert.False(reminders.IsDue(_time.GetUtcNow()));

        var restarted = new ExpiryReminders(
            _directory, _services!.GetRequiredService<Microsoft.Extensions.Options.IOptionsMonitor<NotificationsPolicy>>(), _state, _mailer, Service<MailComposer>(), _time,
            Microsoft.Extensions.Logging.Abstractions.NullLogger<ExpiryReminders>.Instance);
        Assert.False(restarted.IsDue(_time.GetUtcNow()));
        _time.Advance(TimeSpan.FromDays(1));
        Assert.True(restarted.IsDue(_time.GetUtcNow()));
    }

    [Theory]
    [InlineData(null, null, "Change your password:\n    " + Portal + "/password\n", false)]
    [InlineData(NotificationsPolicy.DefaultReminderText, null, "Change your password:\n    " + Portal + "/password\n", false)]
    [InlineData("Old: {Name} {ChangePasswordUrl}", null, "Change your password:\n    " + Portal + "/password\n", true)]
    [InlineData(null, "New: {DisplayName}\n\n{ChangePasswordLink}", "New: due.soon\n\nChange your password:\n    " + Portal + "/password\n", false)]
    public async Task Reminders_are_worded_in_Emails_and_old_wording_under_Notifications_is_only_reported(string? old, string? changed, string text, bool reported)
    {
        EnableReminders("7");
        if (old is not null)
        {
            _policy["Notifications:ReminderText"] = old;
        }

        if (changed is not null)
        {
            _policy["MailTemplates:Templates:0:Mail"] = "PasswordExpiryReminder";
            _policy["MailTemplates:Templates:0:Body"] = changed;
        }

        _directory.AddExpiring("3001", "due.soon", _time.GetUtcNow().AddDays(2));

        Assert.Equal(1, (await RunRemindersAsync())!.Sent);
        var mail = Assert.Single(_mailer.Sent);
        Assert.Equal("Your password expires in 2 days", mail.Subject);
        Assert.Contains(text, mail.TextBody, StringComparison.Ordinal);
        Assert.Equal(reported, _logs.GetSnapshot().Any(record => record.Id.Id == 6222));
    }

    [Fact]
    public async Task Admins_preview_and_start_reminders_from_settings_and_turning_them_on_needs_an_ou_and_the_portal()
    {
        EnableReminders("7");
        _policy["Notifications:ReminderTime"] = "23:00";
        _directory.AddExpiring("3001", "due.soon", _time.GetUtcNow().AddDays(2));
        StartWorker();
        var session = await Broker.SignInAsync(_time);

        var preview = (await SendFromAsync(SettingsOperations.RunAction, new SettingsActionRequest(session, "Notifications", ReminderPreviewAction.Key))).PayloadAs<SettingsActionResult>()!;
        var nothingYet = _mailer.Sent.Count;
        var started = (await SendFromAsync(SettingsOperations.RunAction, new SettingsActionRequest(session, "Notifications", ReminderRunAction.Key))).PayloadAs<SettingsActionResult>()!;
        var mail = await _mailer.NextAsync();
        var section = Assert.Single((await SendFromAsync(SettingsOperations.Get, new SettingsGetRequest(session, "Notifications"))).PayloadAs<SettingsOverview>()!.Details);
        var refused = (await SendFromAsync(SettingsOperations.Update, new SettingsUpdateRequest(session, "Notifications", section.Version,
            JsonSerializer.SerializeToElement(new { PortalAddress = (string?)null, ReminderOus = Array.Empty<string>() })))).PayloadAs<SettingsUpdateResult>()!;

        Assert.True(preview.Succeeded, preview.Message);
        Assert.Equal("1 person would get a reminder now.", preview.Message);
        Assert.Equal(["due.soon (due.soon): expires in 2 days, on 2026-12-19 12:00 UTC, to d***@personal.example"], preview.Details);
        Assert.Equal(0, nothingYet);
        Assert.True(started.Succeeded, started.Message);
        Assert.Equal("due.soon@personal.example", mail.To);
        Assert.False(refused.Saved);
        Assert.Equal(["PortalAddress", "ReminderOus"], refused.Errors.Select(error => error.Field).Order());
    }
}
