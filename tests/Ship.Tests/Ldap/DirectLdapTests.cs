using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Testing;
using Ship.Broker.Core;
using Ship.Broker.Core.Authenticator;
using Ship.Broker.Core.DirectoryText;
using Ship.Broker.Core.People;
using Ship.Broker.Core.Profile;
using Ship.Channel;
using Ship.Core.Directory;
using Ship.Ldap;
using Ship.Ldap.Filters;
using Ship.Tests.Broker;

namespace Ship.Tests.Ldap;

/// <summary>The broker's operations in direct LDAP mode, over Active Directory and OpenLDAP schemas.</summary>
public class DirectLdapTests
{
    private const string NewPassword = "Brand-New-Pa55word";

    [Theory]
    [InlineData(DirectoryFlavor.ActiveDirectory, "jordan.langley")]
    [InlineData(DirectoryFlavor.ActiveDirectory, "jordan.langley@example.test")]
    [InlineData(DirectoryFlavor.OpenLdap, "jordan.langley")]
    [InlineData(DirectoryFlavor.OpenLdap, "jordan@example.test")]
    public async Task Signing_in_binds_as_the_user_and_issues_a_session(DirectoryFlavor flavor, string username)
    {
        var broker = LdapBroker.Create(LdapBroker.Sample(flavor));

        var session = await broker.SignInAsync(username);
        var profile = await broker.SendAsync(BrokerOperations.GetMyProfile, session);

        Assert.True(profile.Success, profile.ErrorMessage);
        Assert.Equal("Jordan Langley", profile.PayloadAs<UserProfile>()!.Account.DisplayName);
        Assert.Contains(LdapBroker.Jordan(broker.Server), broker.Server.BoundAs);
    }

    [Theory]
    [InlineData(DirectoryFlavor.ActiveDirectory)]
    [InlineData(DirectoryFlavor.OpenLdap)]
    public async Task Wrong_passwords_unknown_names_and_the_service_account_all_look_the_same(DirectoryFlavor flavor)
    {
        var broker = LdapBroker.Create(LdapBroker.Sample(flavor));

        var wrong = await broker.SendAsync(BrokerOperations.SignInWithPassword, new PasswordSignInRequest("jane.doe", "not-her-password", TestBroker.PortalSession));
        var unknown = await broker.SendAsync(BrokerOperations.SignInWithPassword, new PasswordSignInRequest("nobody", LdapBroker.Password, TestBroker.PortalSession));
        var service = await broker.SendAsync(BrokerOperations.SignInWithPassword, new PasswordSignInRequest("svc-ship", FakeLdapServer.ServicePassword, TestBroker.PortalSession));

        Assert.All([wrong, unknown, service], response => Assert.Equal(BrokerErrorCodes.InvalidCredentials, response.ErrorCode));
        Assert.Equal(wrong.ErrorMessage, unknown.ErrorMessage);
        Assert.Equal(wrong.ErrorMessage, service.ErrorMessage);
    }

    [Fact]
    public async Task The_service_account_is_recognized_however_its_DN_is_escaped()
    {
        // The server writes the comma as \2C; the settings have it as \, with other spacing and case.
        var server = LdapBroker.Sample(DirectoryFlavor.ActiveDirectory, serviceDn: $@"CN=svc\2Cship,OU=Service,{FakeLdapServer.BaseDn}");
        server.BindDnAsTyped = @"cn = svc\,ship , ou=service, dc=EXAMPLE, dc=test";
        var broker = LdapBroker.Create(server);

        var signIn = await broker.SendAsync(BrokerOperations.SignInWithPassword, new PasswordSignInRequest("svc-ship", FakeLdapServer.ServicePassword, TestBroker.PortalSession));
        var found = await broker.Directory.FindByLoginAsync("svc-ship", TestContext.Current.CancellationToken);

        Assert.Equal(BrokerErrorCodes.InvalidCredentials, signIn.ErrorCode);
        Assert.Null(found);
    }

    [Theory]
    [InlineData(@"CN=svc\2Cship,OU=Service,DC=example,DC=test", @"cn = svc\,ship , ou=service,dc=EXAMPLE,dc=test", true)]
    [InlineData(@"2.5.4.3=svc\2cship,OU=Service,0.9.2342.19200300.100.1.25=example,DC=test", @"CN=svc\,ship,OU=Service,DC=example,DC=test", true)]
    [InlineData(@"CN=Ann  ,DC=test", @"CN=Ann,DC=test", true)]
    [InlineData(@"CN=\41nn,DC=test", @"CN=Ann,DC=test", true)]
    [InlineData(@"CN=Caf\C3\A9,DC=test", "CN=Caf\u00e9,DC=test", true)]
    [InlineData(@"CN=a+UID=b,DC=test", @"uid=b+cn=a,DC=test", true)]
    [InlineData(@"CN=Ann\ ,DC=test", @"CN=Ann,DC=test", false)]
    [InlineData(@"CN=svc\,ship,DC=test", @"CN=svc ship,DC=test", false)]
    [InlineData(@"CN=svc\,ship,DC=test", @"CN=svc,CN=ship,DC=test", false)]
    public void Distinguished_names_compare_after_escapes_and_spacing_are_made_canonical(string left, string right, bool equal)
    {
        Assert.Equal(equal, LdapDn.AreEqual(left, right));
        Assert.Equal(equal, LdapDn.IsWithin(left, right) && LdapDn.IsWithin(right, left));
    }

    [Fact]
    public async Task An_empty_password_never_reaches_the_server()
    {
        var server = LdapBroker.Sample(DirectoryFlavor.OpenLdap);
        var broker = LdapBroker.Create(server);
        var jane = await broker.Directory.FindByLoginAsync("jane.doe", TestContext.Current.CancellationToken);

        var outcome = await broker.Directory.CheckPasswordAsync(jane!, string.Empty, TestContext.Current.CancellationToken);

        Assert.Equal(PasswordCheckOutcome.Invalid, outcome);
        Assert.DoesNotContain(LdapBroker.Jane(server), server.BoundAs);
    }

    [Theory]
    [InlineData(DirectoryFlavor.ActiveDirectory)]
    [InlineData(DirectoryFlavor.OpenLdap)]
    public async Task A_password_that_must_be_changed_sends_the_user_to_change_it(DirectoryFlavor flavor)
    {
        var server = LdapBroker.Sample(flavor);
        server[LdapBroker.Jane(server)].Set(flavor == DirectoryFlavor.OpenLdap ? "pwdReset" : "pwdLastSet", flavor == DirectoryFlavor.OpenLdap ? "TRUE" : "0");
        var broker = LdapBroker.Create(server);

        var response = await broker.SendAsync(BrokerOperations.SignInWithPassword, new PasswordSignInRequest("jane.doe", LdapBroker.Password, TestBroker.PortalSession));

        Assert.Equal(BrokerErrorCodes.PasswordChangeRequired, response.ErrorCode);
    }

    [Theory]
    [InlineData(DirectoryFlavor.ActiveDirectory, "Delete CN=Jane Doe,OU=Staff,DC=example,DC=test unicodePwd")]
    [InlineData(DirectoryFlavor.OpenLdap, "PasswordModify uid=jane.doe,OU=Staff,DC=example,DC=test self")]
    public async Task Changing_a_password_proves_the_current_one_to_the_directory(DirectoryFlavor flavor, string expectedChange)
    {
        var server = LdapBroker.Sample(flavor);
        var broker = LdapBroker.Create(server);

        var wrong = await broker.SendAsync(BrokerOperations.ChangePassword, new PasswordChangeRequest("jane.doe", "not-her-password", NewPassword));
        var weak = await broker.SendAsync(BrokerOperations.ChangePassword, new PasswordChangeRequest("jane.doe", LdapBroker.Password, "short"));
        var changed = await broker.SendAsync(BrokerOperations.ChangePassword, new PasswordChangeRequest("jane.doe", LdapBroker.Password, NewPassword));

        Assert.Equal(BrokerErrorCodes.InvalidCredentials, wrong.ErrorCode);
        Assert.Equal(BrokerErrorCodes.PasswordRejected, weak.ErrorCode);
        Assert.True(changed.Success, changed.ErrorMessage);
        Assert.Equal(NewPassword, server[LdapBroker.Jane(server)].Password);
        Assert.Contains(expectedChange, server.Changes);
    }

    [Theory]
    [InlineData(DirectoryFlavor.ActiveDirectory)]
    [InlineData(DirectoryFlavor.OpenLdap)]
    public async Task Profile_changes_only_write_what_the_policy_lets_the_service_account_write(DirectoryFlavor flavor)
    {
        var server = LdapBroker.Sample(flavor);
        var broker = LdapBroker.Create(server, new Dictionary<string, string?>
        {
            ["Profile:EditableAttributes:0"] = "mobile",
            ["Profile:EditableAttributes:1"] = "otherMailbox",
            ["Profile:BrokerWritableAttributes:0"] = "mobile",
        });
        var session = await broker.SignInAsync("jane.doe");

        var mobile = await broker.SendAsync(ProfileOperations.Update, new ProfileUpdateRequest(session, new Dictionary<string, string?> { ["mobile"] = "+1 555 0100" }));
        var email = await broker.SendAsync(ProfileOperations.Update, new ProfileUpdateRequest(session, new Dictionary<string, string?> { ["otherMailbox"] = "jane@personal.example" }));

        Assert.True(mobile.Success, mobile.ErrorMessage);
        Assert.Equal("+1 555 0100", server[LdapBroker.Jane(server)].Text("mobile"));
        // Without a broker the user's own rights can't be used, so an attribute outside the allow-list isn't written at all.
        Assert.False(email.Success);
        Assert.Null(server[LdapBroker.Jane(server)].Text("otherMailbox"));
        Assert.DoesNotContain(server.Changes, change => change.EndsWith("otherMailbox", StringComparison.Ordinal));
    }

    [Theory]
    [InlineData(DirectoryFlavor.ActiveDirectory)]
    [InlineData(DirectoryFlavor.OpenLdap)]
    public async Task Admins_only_change_accounts_in_the_admin_OUs(DirectoryFlavor flavor)
    {
        var server = LdapBroker.Sample(flavor);
        var logs = new FakeLogCollector();
        var broker = LdapBroker.Create(server, new Dictionary<string, string?> { ["DirectLdap:AdminOus:0"] = LdapBroker.Staff }, logs);
        var admin = await broker.SignInAsync();
        var jane = server.IdOf(LdapBroker.Jane(server)).ToString("D");
        var ann = server.IdOf(LdapBroker.Ann(server)).ToString("D");

        var outside = await broker.SendAsync(AdminOperations.ResetPassword, new AdminPasswordResetRequest(admin, ann, NewPassword, MustChangeAtNextSignIn: false, Unlock: false));
        var inside = await broker.SendAsync(AdminOperations.ResetPassword, new AdminPasswordResetRequest(admin, jane, NewPassword, MustChangeAtNextSignIn: true, Unlock: false));

        Assert.Equal(AdminErrorCodes.AccessDenied, outside.ErrorCode);
        Assert.Equal(LdapBroker.Password, server[LdapBroker.Ann(server)].Password);
        Assert.Contains(logs.GetSnapshot(), record => record.Id.Id == 3207);
        if (flavor == DirectoryFlavor.ActiveDirectory)
        {
            // Direct LDAP can't read AD permissions as the admin, so it can't tell Jane may change her password: refused.
            Assert.Equal(AdminErrorCodes.MustChangeNotPossible, inside.ErrorCode);
            Assert.Equal(LdapBroker.Password, server[LdapBroker.Jane(server)].Password);
            inside = await broker.SendAsync(AdminOperations.ResetPassword, new AdminPasswordResetRequest(admin, jane, NewPassword, MustChangeAtNextSignIn: false, Unlock: false));
        }

        Assert.True(inside.Success, inside.ErrorMessage);
        Assert.Equal(NewPassword, server[LdapBroker.Jane(server)].Password);
        if (flavor == DirectoryFlavor.OpenLdap)
        {
            Assert.Equal("TRUE", server[LdapBroker.Jane(server)].Text("pwdReset"));
        }
    }

    [Fact]
    public async Task Without_admin_OUs_the_console_only_looks()
    {
        var server = LdapBroker.Sample(DirectoryFlavor.ActiveDirectory);
        var broker = LdapBroker.Create(server);
        var admin = await broker.SignInAsync();

        var search = await broker.SendAsync(AdminOperations.SearchUsers, new AdminUserSearchRequest(admin, "doe"));
        var disable = await broker.SendAsync(AdminOperations.SetEnabled, new AdminSetEnabledRequest(admin, server.IdOf(LdapBroker.Jane(server)).ToString("D"), false));

        Assert.Equal(["jane.doe"], search.PayloadAs<AdminUserSearchResult>()!.Users.Select(user => user.SamAccountName));
        Assert.Equal(AdminErrorCodes.AccessDenied, disable.ErrorCode);
        Assert.Equal("512", server[LdapBroker.Jane(server)].Text("userAccountControl"));
    }

    [Fact]
    public async Task OpenLDAP_disables_with_ppolicys_permanent_lock_and_enabling_never_clears_a_lockout()
    {
        var server = LdapBroker.Sample(DirectoryFlavor.OpenLdap);
        var broker = LdapBroker.Create(server, new Dictionary<string, string?> { ["DirectLdap:AdminOus:0"] = LdapBroker.Staff });
        var admin = await broker.SignInAsync();
        var jane = server.IdOf(LdapBroker.Jane(server)).ToString("D");

        var disabled = await broker.SendAsync(AdminOperations.SetEnabled, new AdminSetEnabledRequest(admin, jane, false));
        var lockedBySignIn = server[LdapBroker.Jane(server)].Text("pwdAccountLockedTime");
        var enabled = await broker.SendAsync(AdminOperations.SetEnabled, new AdminSetEnabledRequest(admin, jane, true));
        server[LdapBroker.Jane(server)].Set("pwdAccountLockedTime", "20261217110000Z");
        var enabledAgain = await broker.SendAsync(AdminOperations.SetEnabled, new AdminSetEnabledRequest(admin, jane, true));

        Assert.True(disabled.Success, disabled.ErrorMessage);
        Assert.Equal(OpenLdapFilter.PermanentLock, lockedBySignIn);
        Assert.True(enabled.Success, enabled.ErrorMessage);
        Assert.True(enabledAgain.Success, enabledAgain.ErrorMessage);
        Assert.Equal("20261217110000Z", server[LdapBroker.Jane(server)].Text("pwdAccountLockedTime"));
        Assert.True(enabledAgain.PayloadAs<AdminUserDetails>()!.Summary.LockedOut);
    }

    [Theory]
    [InlineData(DirectoryFlavor.ActiveDirectory)]
    [InlineData(DirectoryFlavor.OpenLdap)]
    public async Task Admins_and_protected_groups_count_as_protected_for_recovery(DirectoryFlavor flavor)
    {
        var server = LdapBroker.Sample(flavor);
        server.AddGroup("Family Admins", $"CN=Family Admins,{LdapBroker.Other}", 1301, LdapBroker.Jane(server));
        var broker = LdapBroker.Create(server, new Dictionary<string, string?> { ["DirectLdap:ProtectedGroups:0"] = "Family Admins" });
        var ct = TestContext.Current.CancellationToken;

        var jordan = await broker.Directory.FindRecoveryAccountAsync("jordan.langley", ct);
        var jane = await broker.Directory.FindRecoveryAccountAsync("jane.doe", ct);
        var ann = await broker.Directory.FindRecoveryAccountAsync("ann.other", ct);

        Assert.Equal(1, jordan!.AdminCount);
        Assert.Equal(1, jane!.AdminCount);
        Assert.Equal(0, ann!.AdminCount);
        Assert.Contains(server.SidOf($"CN=Family Admins,{LdapBroker.Other}"), jane.GroupSids!);
    }

    [Theory]
    [InlineData(DirectoryFlavor.ActiveDirectory)]
    [InlineData(DirectoryFlavor.OpenLdap)]
    public async Task A_lookup_by_recovery_email_says_when_it_was_cut_short_counting_the_service_account(DirectoryFlavor flavor)
    {
        var server = LdapBroker.Sample(flavor);
        var attribute = server.IsAd ? "otherMailbox" : "description";
        foreach (var dn in new[] { server.ServiceDn, LdapBroker.Jane(server), LdapBroker.Ann(server) })
        {
            server[dn].Set(attribute, "Shared@Personal.Example");
        }

        var broker = LdapBroker.Create(server, server.IsAd ? null : new Dictionary<string, string?> { ["DirectLdap:RecoveryEmailAttribute"] = attribute });
        var ct = TestContext.Current.CancellationToken;

        var cut = await broker.Directory.FindRecoveryAccountsByEmailAsync("shared@personal.example", 2, ct);
        var whole = await broker.Directory.FindRecoveryAccountsByEmailAsync("shared@personal.example", 3, ct);

        Assert.True(cut.Truncated);
        Assert.Empty(cut.Accounts);
        Assert.False(whole.Truncated);
        Assert.Equal(["ann.other", "jane.doe"], whole.Accounts.Select(account => account.Account.SamAccountName).Order());
    }

    [Fact]
    public async Task Groups_nested_past_the_limit_make_membership_unknown_rather_than_shorter()
    {
        // Jane is in Level 0, which is in Level 1, ... up to Level 11, the protected group: twelve levels above her.
        var server = LdapBroker.Sample(DirectoryFlavor.OpenLdap);
        var below = LdapBroker.Jane(server);
        for (var level = 0; level <= 11; level++)
        {
            var dn = $"cn=Level {level},{LdapBroker.Other}";
            server.AddGroup($"Level {level}", dn, 1500 + level, below);
            below = dn;
        }

        var logs = new FakeLogCollector();
        var broker = LdapBroker.Create(server, new Dictionary<string, string?> { ["DirectLdap:ProtectedGroups:0"] = "Level 11" }, logs);
        var ct = TestContext.Current.CancellationToken;

        var jane = await broker.Directory.FindRecoveryAccountAsync("jane.doe", ct);
        var account = await broker.Directory.FindByLoginAsync("jane.doe", ct);
        var inTop = await ((Ship.Broker.Core.Admin.IAdminDirectory)broker.Directory).IsMemberOfGroupAsync(account!, "Level 11", ct);
        var ann = await broker.Directory.FindRecoveryAccountAsync("ann.other", ct);

        // Unknown groups count as protected on their own; adminCount stays what the directory says.
        Assert.Equal(0, jane!.AdminCount);
        Assert.Null(jane.GroupSids);
        Assert.False(inTop);
        Assert.Contains(logs.GetSnapshot(), record => record.Id.Id == 3212);
        Assert.Equal(0, ann!.AdminCount);
        Assert.NotNull(ann.GroupSids);
    }

    [Fact]
    public async Task UniqueMember_values_with_a_unique_identifier_still_count_as_membership()
    {
        // Jane is in Uniques as "her DN#'0101'B", which an equality search for her bare DN doesn't match; Uniques is in Outer.
        var server = LdapBroker.Sample(DirectoryFlavor.OpenLdap);
        server.Add($"cn=Uniques,{LdapBroker.Other}", ("objectClass", ["top", "groupOfUniqueNames"]), ("cn", ["Uniques"]), ("uniqueMember", [$"{LdapBroker.Jane(server)}#'0101'B"]));
        server.AddGroup("Outer", $"cn=Outer,{LdapBroker.Other}", 1600, $"cn=Uniques,{LdapBroker.Other}");
        var broker = LdapBroker.Create(server, new Dictionary<string, string?> { ["DirectLdap:ProtectedGroups:0"] = "Outer" });
        var ct = TestContext.Current.CancellationToken;

        var jane = await broker.Directory.FindRecoveryAccountAsync("jane.doe", ct);
        var ann = await broker.Directory.FindRecoveryAccountAsync("ann.other", ct);

        Assert.Equal(1, jane!.AdminCount);
        Assert.Contains(server.SidOf($"cn=Uniques,{LdapBroker.Other}"), jane.GroupSids!);
        Assert.Contains(server.SidOf($"cn=Outer,{LdapBroker.Other}"), jane.GroupSids!);
        Assert.Equal(0, ann!.AdminCount);

        // A value that can't be read only matters for the account it could name: Ann is unaffected by one that isn't a DN at
        // all, while one naming Jane with a malformed identifier makes Jane's membership unknown (once the index is read again).
        server[$"cn=Uniques,{LdapBroker.Other}"].Set("uniqueMember", "not a dn#'1'B", $"{LdapBroker.Jane(server)}#'01x'B");
        ((Microsoft.Extensions.Time.Testing.FakeTimeProvider)broker.Time).Advance(Ship.Ldap.Directory.LdapDirectory.UniqueMemberIndexLifetime);
        var annAgain = await broker.Directory.FindRecoveryAccountAsync("ann.other", ct);
        var unknown = await broker.Directory.FindRecoveryAccountAsync("jane.doe", ct);
        Assert.Equal(0, annAgain!.AdminCount);
        Assert.NotNull(annAgain.GroupSids);
        Assert.Equal(0, unknown!.AdminCount);
        Assert.Null(unknown.GroupSids);
    }

    [Fact]
    public async Task Concurrent_lookups_share_one_uniqueMember_scan_and_a_failed_one_isnt_kept()
    {
        var server = LdapBroker.Sample(DirectoryFlavor.OpenLdap);
        server.Add($"cn=Uniques,{LdapBroker.Other}", ("objectClass", ["top", "groupOfUniqueNames"]), ("cn", ["Uniques"]), ("uniqueMember", [$"{LdapBroker.Jane(server)}#'0101'B"]));
        var broker = LdapBroker.Create(server, new Dictionary<string, string?> { ["DirectLdap:ProtectedGroups:0"] = "Uniques" });
        var ct = TestContext.Current.CancellationToken;
        var started = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        static bool IsScan(string filter) => filter.Contains("(uniqueMember=*)", StringComparison.Ordinal);
        server.BeforeSearch = filter =>
        {
            if (!IsScan(filter))
            {
                return Task.CompletedTask;
            }

            started.TrySetResult();
            return release.Task;
        };

        // Many lookups at once (as anonymous recovery requests could be), and one that gives up while it waits.
        var lookups = Enumerable.Range(0, 8).Select(_ => broker.Directory.FindRecoveryAccountAsync("jane.doe", ct)).ToList();
        using var impatient = new CancellationTokenSource();
        var givesUp = broker.Directory.FindRecoveryAccountAsync("ann.other", impatient.Token);
        await started.Task.WaitAsync(TimeSpan.FromSeconds(10), ct);
        await impatient.CancelAsync();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => givesUp);
        release.SetResult();
        var results = await Task.WhenAll(lookups);

        Assert.All(results, jane => Assert.Equal(1, jane!.AdminCount));
        Assert.All(results, jane => Assert.NotNull(jane!.GroupSids));
        Assert.Equal(1, broker.Directory.UniqueMemberScans);
        Assert.Single(server.Searches, IsScan);

        // A scan that fails isn't kept: that lookup's membership is unknown, and the next one scans again.
        ((Microsoft.Extensions.Time.Testing.FakeTimeProvider)broker.Time).Advance(Ship.Ldap.Directory.LdapDirectory.UniqueMemberIndexLifetime);
        server.BeforeSearch = filter => IsScan(filter) ? Task.FromException(new Ship.Ldap.Client.LdapResultException(51, "busy")) : Task.CompletedTask;
        var failed = await broker.Directory.FindRecoveryAccountAsync("jane.doe", ct);
        server.BeforeSearch = null;
        var again = await broker.Directory.FindRecoveryAccountAsync("jane.doe", ct);

        Assert.Null(failed!.GroupSids);
        Assert.NotNull(again!.GroupSids);
        Assert.Equal(3, broker.Directory.UniqueMemberScans);
    }

    [Fact]
    public async Task Many_groupOfUniqueNames_groups_dont_make_membership_unknown()
    {
        // More groups than one search returns at once: membership through one of them is still found.
        var server = LdapBroker.Sample(DirectoryFlavor.OpenLdap);
        for (var i = 0; i <= 2000; i++)
        {
            server.Add($"cn=Team {i},{LdapBroker.Other}", ("objectClass", ["top", "groupOfUniqueNames"]), ("cn", [$"Team {i}"]),
                ("uniqueMember", [i == 1999 ? $"{LdapBroker.Jane(server)}#'1'B" : LdapBroker.Ann(server)]));
        }

        var broker = LdapBroker.Create(server, new Dictionary<string, string?> { ["DirectLdap:ProtectedGroups:0"] = "Team 1999" });
        var ct = TestContext.Current.CancellationToken;

        var jane = await broker.Directory.FindRecoveryAccountAsync("jane.doe", ct);
        var jordan = await broker.Directory.FindRecoveryAccountAsync("jordan.langley", ct);

        Assert.Equal(1, jane!.AdminCount);
        Assert.Contains(server.SidOf($"cn=Team 1999,{LdapBroker.Other}"), jane.GroupSids!);
        Assert.NotNull(jordan!.GroupSids);
    }

    [Fact]
    public async Task Without_tokenGroups_the_groups_a_primary_group_is_nested_in_count_too()
    {
        // Jane's primary group is Staff Users, which is in Strong Recovery (protected), only by that nesting.
        var server = LdapBroker.Sample(DirectoryFlavor.ActiveDirectory);
        server.TokenGroupsReadable = false;
        server.AddGroup("Staff Users", $"CN=Staff Users,{LdapBroker.Other}", 1310);
        server.AddGroup("Strong Recovery", $"CN=Strong Recovery,{LdapBroker.Other}", 1311, $"CN=Staff Users,{LdapBroker.Other}");
        server[LdapBroker.Jane(server)].Set("primaryGroupID", "1310");
        server[LdapBroker.Ann(server)].Set("primaryGroupID", "1399");
        server[LdapBroker.Jordan(server)].Set("primaryGroupID");
        var logs = new FakeLogCollector();
        var broker = LdapBroker.Create(server, new Dictionary<string, string?> { ["DirectLdap:ProtectedGroups:0"] = "Strong Recovery" }, logs);
        var ct = TestContext.Current.CancellationToken;

        var jane = await broker.Directory.FindRecoveryAccountAsync("jane.doe", ct);
        var ann = await broker.Directory.FindRecoveryAccountAsync("ann.other", ct);
        // Jordan has no primaryGroupID at all (or it can't be read): as unknown as a missing group.
        var jordan = await broker.Directory.FindRecoveryAccountAsync("jordan.langley", ct);

        Assert.Null(jordan!.GroupSids);
        Assert.Equal(0, jordan.AdminCount);
        Assert.Equal(1, jane!.AdminCount);
        Assert.Contains(server.SidOf($"CN=Staff Users,{LdapBroker.Other}"), jane.GroupSids!);
        Assert.Contains(server.SidOf($"CN=Strong Recovery,{LdapBroker.Other}"), jane.GroupSids!);
        // A primary group that can't be found makes the groups unknown rather than leaving its parents out.
        Assert.Equal(0, ann!.AdminCount);
        Assert.Null(ann.GroupSids);
        Assert.Contains(logs.GetSnapshot(), record => record.Id.Id == 3214);
    }

    [Fact]
    public async Task Every_uid_value_counts_for_posixGroup_membership()
    {
        // Jane has two uid values; the posixGroup names the second one.
        var server = LdapBroker.Sample(DirectoryFlavor.OpenLdap);
        server[LdapBroker.Jane(server)].Set("uid", "jane.doe", "jdoe");
        server.Add($"cn=Wardens,{LdapBroker.Other}", ("objectClass", ["top", "posixGroup"]), ("cn", ["Wardens"]), ("memberUid", ["jdoe"]));
        var broker = LdapBroker.Create(server, new Dictionary<string, string?> { ["DirectLdap:ProtectedGroups:0"] = "Wardens" });
        var ct = TestContext.Current.CancellationToken;

        var jane = await broker.Directory.FindRecoveryAccountAsync("jane.doe", ct);
        var account = await broker.Directory.FindByLoginAsync("jane.doe", ct);
        var profile = await broker.Directory.ReadProfileAsUserAsync(account!, ct);

        Assert.Equal(1, jane!.AdminCount);
        Assert.Contains(server.SidOf($"cn=Wardens,{LdapBroker.Other}"), jane.GroupSids!);
        Assert.Contains("Wardens", profile.Groups);

        // More uid values than membership is looked up by: unknown, not a shorter list.
        server[LdapBroker.Jane(server)].Set("uid", [.. Enumerable.Range(0, 21).Select(i => i == 0 ? "jane.doe" : $"jane{i}")]);
        var many = await broker.Directory.FindRecoveryAccountAsync("jane.doe", ct);
        Assert.Equal(0, many!.AdminCount);
        Assert.Null(many.GroupSids);
    }

    [Fact]
    public async Task A_POSIX_primary_group_counts_as_membership_with_the_groups_it_is_in()
    {
        // Jane's gidNumber is Wardens' (her primary group, not named in memberUid), and Wardens is in Vault, which is protected.
        var server = LdapBroker.Sample(DirectoryFlavor.OpenLdap);
        server[LdapBroker.Jane(server)].Set("gidNumber", "5000");
        server.Add($"cn=Wardens,{LdapBroker.Other}", ("objectClass", ["top", "posixGroup"]), ("cn", ["Wardens"]), ("gidNumber", ["5000"]));
        server.AddGroup("Vault", $"cn=Vault,{LdapBroker.Other}", 1700, $"cn=Wardens,{LdapBroker.Other}");
        server[LdapBroker.Ann(server)].Set("gidNumber", "not a number");
        var broker = LdapBroker.Create(server, new Dictionary<string, string?> { ["DirectLdap:ProtectedGroups:0"] = "Vault" });
        var ct = TestContext.Current.CancellationToken;

        var jane = await broker.Directory.FindRecoveryAccountAsync("jane.doe", ct);
        var profile = await broker.Directory.ReadProfileAsUserAsync((await broker.Directory.FindByLoginAsync("jane.doe", ct))!, ct);
        var ann = await broker.Directory.FindRecoveryAccountAsync("ann.other", ct);
        var jordan = await broker.Directory.FindRecoveryAccountAsync("jordan.langley", ct);

        Assert.Equal(1, jane!.AdminCount);
        Assert.Contains(server.SidOf($"cn=Wardens,{LdapBroker.Other}"), jane.GroupSids!);
        Assert.Contains(server.SidOf($"cn=Vault,{LdapBroker.Other}"), jane.GroupSids!);
        Assert.Contains("Wardens", profile.Groups);
        // A gidNumber that can't be read makes the groups unknown; no gidNumber at all is just no POSIX primary group.
        Assert.Null(ann!.GroupSids);
        Assert.NotNull(jordan!.GroupSids);
    }

    [Fact]
    public async Task Account_state_that_cant_be_read_never_reads_as_the_harmless_value()
    {
        var server = LdapBroker.Sample(DirectoryFlavor.ActiveDirectory);
        var jane = server[LdapBroker.Jane(server)];
        jane.Set("msDS-User-Account-Control-Computed", "0");
        jane.Set("accountExpires", "9223372036854775807");
        var broker = LdapBroker.Create(server);
        var ct = TestContext.Current.CancellationToken;
        var account = (await broker.Directory.FindByLoginAsync("jane.doe", ct))!;

        var readable = await broker.Directory.GetAccountStateAsync(account, ct);
        jane.Set("msDS-User-Account-Control-Computed", "16");
        var locked = await broker.Directory.GetAccountStateAsync(account, ct);
        jane.Set("msDS-User-Account-Control-Computed");
        var noComputed = await broker.Directory.GetAccountStateAsync(account, ct);
        jane.Set("msDS-User-Account-Control-Computed", "0");
        jane.Set("accountExpires", "soon");
        var badExpiry = await broker.Directory.GetAccountStateAsync(account, ct);
        jane.Set("accountExpires", "0");
        jane.Set("pwdLastSet");
        var noPwdLastSet = await broker.Directory.GetAccountStateAsync(account, ct);
        jane.Set("pwdLastSet", "0");
        jane.Set("userAccountControl");
        var noFlags = await broker.Directory.GetAccountStateAsync(account, ct);
        // Session resolution and Entra sign-in don't bind as the user: an account whose userAccountControl can't be read is disabled.
        var disabled = await broker.Directory.FindBySidAsync(account.Sid, ct);
        jane.Set("userAccountControl", "512");
        jane.Set("adminCount", "yes");
        var protectedJane = await broker.Directory.FindRecoveryAccountAsync("jane.doe", ct);

        Assert.NotNull(readable);
        Assert.False(readable.LockedOut);
        Assert.Null(readable.AccountExpires);
        Assert.True(locked!.LockedOut);
        Assert.Null(noComputed);
        Assert.Null(badExpiry);
        Assert.Null(noPwdLastSet);
        Assert.Null(noFlags);
        Assert.False(disabled!.IsEnabled);
        Assert.Equal(1, protectedJane!.AdminCount);
    }

    [Theory]
    [InlineData(2, null)]
    [InlineData(null, Ship.Ldap.Client.PasswordPolicyResponse.ChangeAfterReset)]
    public async Task OpenLDAP_grace_logins_and_must_change_answers_lead_to_the_change_page(int? graceLeft, int? error)
    {
        var server = LdapBroker.Sample(DirectoryFlavor.OpenLdap);
        server.BindPolicies[LdapBroker.Jane(server)] = new Ship.Ldap.Client.PasswordPolicyResponse(null, graceLeft, error);
        var broker = LdapBroker.Create(server);

        var signIn = await broker.SendAsync(BrokerOperations.SignInWithPassword, new PasswordSignInRequest("jane.doe", LdapBroker.Password, TestBroker.PortalSession));
        // The change binds on a grace login (or after the reset) too, and goes through.
        var changed = await broker.SendAsync(BrokerOperations.ChangePassword, new PasswordChangeRequest("jane.doe", LdapBroker.Password, NewPassword));

        // Never a session on a grace login (or a password that must be changed): the change page instead.
        Assert.Equal(BrokerErrorCodes.PasswordChangeRequired, signIn.ErrorCode);
        Assert.True(changed.Success, changed.ErrorMessage);
    }

    [Theory]
    [InlineData(0, null)]
    [InlineData(null, Ship.Ldap.Client.PasswordPolicyResponse.PasswordExpired)]
    public async Task An_OpenLDAP_password_expired_past_its_grace_logins_is_sent_to_a_reset_not_counted_as_wrong(int? graceLeft, int? error)
    {
        // The sign-in took the last grace login, or none were left: a change would have to bind with it and be refused too.
        var server = LdapBroker.Sample(DirectoryFlavor.OpenLdap);
        server.BindPolicies[LdapBroker.Jane(server)] = new Ship.Ldap.Client.PasswordPolicyResponse(null, graceLeft, error);
        var broker = LdapBroker.Create(server);

        var signIn = await broker.SendAsync(BrokerOperations.SignInWithPassword, new PasswordSignInRequest("jane.doe", LdapBroker.Password, TestBroker.PortalSession));
        server.BindPolicies[LdapBroker.Jane(server)] = new Ship.Ldap.Client.PasswordPolicyResponse(null, null, Ship.Ldap.Client.PasswordPolicyResponse.PasswordExpired);
        // More tries than the sign-in throttle allows: the password is right each time, so none count against her.
        var changes = new List<BrokerResponse>();
        for (var i = 0; i <= Ship.Broker.Core.Passwords.SignInThrottle.MaxAttempts; i++)
        {
            changes.Add(await broker.SendAsync(BrokerOperations.ChangePassword, new PasswordChangeRequest("jane.doe", LdapBroker.Password, NewPassword)));
        }

        var wrong = await broker.SendAsync(BrokerOperations.ChangePassword, new PasswordChangeRequest("jane.doe", "not-her-password", NewPassword));

        Assert.Equal(BrokerErrorCodes.PasswordExpiredNoChange, signIn.ErrorCode);
        Assert.All(changes, change => Assert.Equal(BrokerErrorCodes.PasswordExpiredNoChange, change.ErrorCode));
        Assert.Equal(BrokerErrorCodes.InvalidCredentials, wrong.ErrorCode);
    }

    [Fact]
    public async Task OpenLDAP_expiry_comes_from_the_users_policy_and_unknown_expiry_refuses_Microsoft_sign_in()
    {
        var server = LdapBroker.Sample(DirectoryFlavor.OpenLdap);
        server.Add($"cn=Strict,{LdapBroker.Other}", ("objectClass", ["top", "device", "pwdPolicy"]), ("cn", ["Strict"]), ("pwdMaxAge", ["86400"]));
        server.Add($"cn=Default,{LdapBroker.Other}", ("objectClass", ["top", "device", "pwdPolicy"]), ("cn", ["Default"]));
        var jane = server[LdapBroker.Jane(server)];
        jane.Set("pwdChangedTime", "20261201000000Z");
        var broker = LdapBroker.Create(server);
        var ct = TestContext.Current.CancellationToken;
        var account = (await broker.Directory.FindByLoginAsync("jane.doe", ct))!;

        // No policy SHIP can read: whether the password expired can't be told, so Microsoft sign-in is refused.
        var unknown = await broker.Directory.GetAccountStateAsync(account, ct);
        var passwordSignIn = await broker.SendAsync(BrokerOperations.SignInWithPassword, new PasswordSignInRequest("jane.doe", LdapBroker.Password, TestBroker.PortalSession));

        // Her own policy (pwdPolicySubentry) says passwords last a day: hers expired, though the server sent no control.
        jane.Set("pwdPolicySubentry", $"cn=Strict,{LdapBroker.Other}");
        var expired = await broker.Directory.GetAccountStateAsync(account, ct);
        var expiredSignIn = await broker.SendAsync(BrokerOperations.SignInWithPassword, new PasswordSignInRequest("jane.doe", LdapBroker.Password, TestBroker.PortalSession));

        // Without one of her own, the default named in the settings applies (here: passwords don't expire).
        jane.Set("pwdPolicySubentry");
        server.PasswordPolicyDn = $"cn=Default,{LdapBroker.Other}";
        var byDefault = await LdapBroker.Create(server).Directory.GetAccountStateAsync(account, ct);

        Assert.Null(unknown);
        Assert.True(passwordSignIn.Success, passwordSignIn.ErrorMessage);
        Assert.True(expired!.PasswordExpired);
        Assert.Equal(BrokerErrorCodes.PasswordChangeRequired, expiredSignIn.ErrorCode);
        Assert.False(byDefault!.PasswordExpired);
    }

    [Theory]
    [InlineData(DirectoryFlavor.ActiveDirectory)]
    [InlineData(DirectoryFlavor.OpenLdap)]
    public async Task Lockout_notices_find_only_lockouts_since_the_time_asked_for(DirectoryFlavor flavor)
    {
        var server = LdapBroker.Sample(flavor);
        var now = TestBroker.Clock().GetUtcNow();
        string At(DateTimeOffset time) => server.IsAd
            ? time.UtcDateTime.ToFileTimeUtc().ToString(System.Globalization.CultureInfo.InvariantCulture)
            : time.UtcDateTime.ToString("yyyyMMddHHmmss'Z'", System.Globalization.CultureInfo.InvariantCulture);
        var attribute = server.IsAd ? "lockoutTime" : "pwdAccountLockedTime";
        server[LdapBroker.Jane(server)].Set(attribute, At(now.AddMinutes(-1)));
        // Long ago: an old lockout (AD), or OpenLDAP's permanent lock, which is how SHIP disables an account.
        server[LdapBroker.Ann(server)].Set(attribute, server.IsAd ? At(now.AddDays(-2)) : "000001010000Z");
        if (server.IsAd)
        {
            server[LdapBroker.Jordan(server)].Set(attribute, "0");
        }

        var locked = await LdapBroker.Create(server).Directory.FindLockedOutAsync(now.AddMinutes(-10), 100, TestContext.Current.CancellationToken);

        var found = Assert.Single(locked);
        Assert.Equal("jane.doe", found.SamAccountName);
        Assert.Equal(now.AddMinutes(-1).ToUnixTimeSeconds(), found.LockedAt.ToUnixTimeSeconds());
    }

    [Theory]
    [InlineData(DirectoryFlavor.ActiveDirectory)]
    [InlineData(DirectoryFlavor.OpenLdap)]
    public async Task Password_expiry_reminders_find_passwords_expiring_in_the_OUs_with_their_addresses(DirectoryFlavor flavor)
    {
        var server = LdapBroker.Sample(flavor);
        var now = TestBroker.Clock().GetUtcNow();
        var jane = server[LdapBroker.Jane(server)];
        var jordan = server[LdapBroker.Jordan(server)];
        var ann = server[LdapBroker.Ann(server)];
        if (server.IsAd)
        {
            // msDS-UserPasswordExpiryTimeComputed, so fine-grained policies count.
            jane.Set("msDS-UserPasswordExpiryTimeComputed", now.AddDays(2).ToFileTime().ToString(System.Globalization.CultureInfo.InvariantCulture));
            jane.Set("otherMailbox", "jane@personal.example");
            jordan.Set("msDS-UserPasswordExpiryTimeComputed", now.AddDays(30).ToFileTime().ToString(System.Globalization.CultureInfo.InvariantCulture));
            ann.Set("msDS-UserPasswordExpiryTimeComputed", now.AddDays(1).ToFileTime().ToString(System.Globalization.CultureInfo.InvariantCulture));
        }
        else
        {
            // ppolicy: three-day passwords; Jordan's was never changed under it (no pwdChangedTime), which never expires.
            server.Add($"cn=Strict,{LdapBroker.Other}", ("objectClass", ["top", "device", "pwdPolicy"]), ("cn", ["Strict"]), ("pwdMaxAge", ["259200"]));
            foreach (var entry in new[] { jane, jordan, ann })
            {
                entry.Set("pwdPolicySubentry", $"cn=Strict,{LdapBroker.Other}");
            }

            jane.Set("pwdChangedTime", "20261216120000Z");
            jordan.Set("pwdChangedTime");
            ann.Set("pwdChangedTime", "20261216120000Z");
        }

        var broker = LdapBroker.Create(server);
        var ct = TestContext.Current.CancellationToken;
        var scan = await broker.Directory.FindPasswordExpiriesAsync(
            new Ship.Broker.Core.Notifications.ExpirySearch([LdapBroker.Staff], now.AddDays(7), WithGroups: true, MaxScanned: 100), ct);
        var contact = await broker.Directory.FindContactAsync((await broker.Directory.FindByLoginAsync("jane.doe", ct))!.Sid, ct);

        var found = Assert.Single(scan.Accounts);
        Assert.Equal("jane.doe", found.Account.SamAccountName);
        Assert.Equal(server.IsAd ? now.AddDays(2) : new DateTimeOffset(2026, 12, 19, 12, 0, 0, TimeSpan.Zero), found.PasswordExpires);
        Assert.False(found.SmartcardRequired);
        Assert.NotNull(found.GroupSids);
        Assert.Equal((server.IsAd ? "jane@personal.example" : null, "jane@example.test"), (found.RecoveryEmail, found.Mail));
        Assert.Equal("jane@example.test", contact?.Mail);
        Assert.Equal(2, scan.Scanned);
    }

    [Fact]
    public async Task OpenLDAP_expiry_and_validity_that_cant_be_read_refuse_Microsoft_sign_in()
    {
        var server = LdapBroker.Sample(DirectoryFlavor.OpenLdap);
        server.Add($"cn=Strict,{LdapBroker.Other}", ("objectClass", ["top", "device", "pwdPolicy"]), ("cn", ["Strict"]), ("pwdMaxAge", ["86400"]));
        var jane = server[LdapBroker.Jane(server)];
        jane.Set("pwdPolicySubentry", $"cn=Strict,{LdapBroker.Other}");
        var broker = LdapBroker.Create(server);
        var ct = TestContext.Current.CancellationToken;
        var account = (await broker.Directory.FindByLoginAsync("jane.doe", ct))!;
        async Task<Ship.Broker.Core.Entra.EntraAccountState?> StateAsync() => await broker.Directory.GetAccountStateAsync(account, ct);

        // Passwords expire under her policy, but hers has no pwdChangedTime: like ppolicy, that never expires. One that
        // isn't a time can't be read.
        var noChangeTime = await StateAsync();
        jane.Set("pwdChangedTime", "yesterday");
        var badChangeTime = await StateAsync();
        jane.Set("pwdChangedTime", "20261217000000Z");
        var known = await StateAsync();
        // A maximum age that isn't a number is no policy at all, not "never expires".
        server[$"cn=Strict,{LdapBroker.Other}"].Set("pwdMaxAge", "forever");
        var badMaxAge = await StateAsync();
        server[$"cn=Strict,{LdapBroker.Other}"].Set("pwdMaxAge", "86400");
        // ppolicy's account validity: ended, not started yet, or unreadable.
        jane.Set("pwdEndTime", "20261201000000Z");
        var ended = await StateAsync();
        jane.Set("pwdEndTime");
        jane.Set("pwdStartTime", "20270101000000Z");
        var notStarted = await StateAsync();
        jane.Set("pwdStartTime", "soon");
        var badStart = await StateAsync();

        Assert.False(noChangeTime!.PasswordExpired);
        Assert.Null(badChangeTime);
        Assert.NotNull(known);
        Assert.False(known.PasswordExpired);
        Assert.Null(known.AccountExpires);
        Assert.Null(badMaxAge);
        Assert.True(ended!.AccountExpires <= broker.Time.GetUtcNow());
        Assert.True(notStarted!.AccountExpires <= broker.Time.GetUtcNow());
        Assert.Null(badStart);
    }

    [Fact]
    public async Task Group_and_POSIX_attributes_that_cant_be_read_make_membership_unknown()
    {
        // OpenLDAP: a posixAccount whose gidNumber can't be read (missing or not a number) has an unknown primary group.
        var openLdap = LdapBroker.Sample(DirectoryFlavor.OpenLdap);
        openLdap[LdapBroker.Jane(openLdap)].Set("objectClass", "top", "person", "organizationalPerson", "inetOrgPerson", "posixAccount");
        openLdap[LdapBroker.Ann(openLdap)].Set("objectClass", "top", "person", "organizationalPerson", "inetOrgPerson", "posixAccount");
        openLdap[LdapBroker.Ann(openLdap)].Set("gidNumber", "staff");
        var ldapBroker = LdapBroker.Create(openLdap);
        var ct = TestContext.Current.CancellationToken;

        var noGid = await ldapBroker.Directory.FindRecoveryAccountAsync("jane.doe", ct);
        var badGid = await ldapBroker.Directory.FindRecoveryAccountAsync("ann.other", ct);
        var notPosix = await ldapBroker.Directory.FindRecoveryAccountAsync("jordan.langley", ct);

        // Active Directory without tokenGroups: a group in the chain whose objectSid can't be read isn't left out quietly.
        var ad = LdapBroker.Sample(DirectoryFlavor.ActiveDirectory);
        ad.TokenGroupsReadable = false;
        ad.AddGroup("Hidden", $"CN=Hidden,{LdapBroker.Other}", 1800, LdapBroker.Jane(ad)).Set("objectSid");
        var adJane = await LdapBroker.Create(ad).Directory.FindRecoveryAccountAsync("jane.doe", ct);

        Assert.Null(noGid!.GroupSids);
        Assert.Equal(0, noGid.AdminCount);
        Assert.Null(badGid!.GroupSids);
        Assert.NotNull(notPosix!.GroupSids);
        Assert.Null(adJane!.GroupSids);
    }

    [Fact]
    public async Task An_OpenLDAP_account_without_pwdChangedTime_signs_in_with_Microsoft()
    {
        // Added before passwords expired (or with slapadd): no pwdChangedTime, which ppolicy treats as never expiring.
        var server = LdapBroker.Sample(DirectoryFlavor.OpenLdap);
        server.Add($"cn=Strict,{LdapBroker.Other}", ("objectClass", ["top", "device", "pwdPolicy"]), ("cn", ["Strict"]), ("pwdMaxAge", ["86400"]));
        server.PasswordPolicyDn = $"cn=Strict,{LdapBroker.Other}";
        server.AddGroup("Entra Users", $"cn=Entra Users,{LdapBroker.Other}", 1900, LdapBroker.Jane(server));
        var entra = new FakeEntra();
        var time = TestBroker.Clock();
        var policy = FakeEntra.Policy();
        policy["EntraSignIn:AccountMatching"] = "UserPrincipalName";
        policy["EntraSignIn:AllowedGroups:0"] = "Entra Users";
        var broker = LdapBroker.Create(server, policy, services: services =>
            services.AddSingleton<Ship.Broker.Core.Entra.IEntraMetadata>(new Ship.Broker.Core.Entra.EntraMetadata(entra, time, Microsoft.Extensions.Logging.Abstractions.NullLogger<Ship.Broker.Core.Entra.EntraMetadata>.Instance)));
        var claims = FakeEntra.Claims(broker.Time.GetUtcNow());
        claims.Remove("onprem_sid");
        claims["upn"] = claims["preferred_username"] = "jane@example.test";

        var signIn = await broker.SendAsync(EntraOperations.SignIn, new EntraSignInRequest(entra.IdToken(claims), EntraSignIn.NonceFor(TestBroker.PortalSession), TestBroker.PortalSession));

        Assert.True(signIn.Success, signIn.ErrorMessage);
        Assert.Equal("jane.doe", signIn.PayloadAs<SignInResult>()!.Account.SamAccountName);
    }

    [Fact]
    public void The_password_policy_response_control_is_read_like_ppolicy_writes_it()
    {
        Assert.Equal(new Ship.Ldap.Client.PasswordPolicyResponse(null, 3, null), Ship.Ldap.Client.LdapAsn.PasswordPolicy(Ship.Ldap.Client.LdapAsn.PasswordPolicy(3, null, null)));
        Assert.Equal(new Ship.Ldap.Client.PasswordPolicyResponse(600, null, null), Ship.Ldap.Client.LdapAsn.PasswordPolicy(Ship.Ldap.Client.LdapAsn.PasswordPolicy(null, 600, null)));
        Assert.Equal(new Ship.Ldap.Client.PasswordPolicyResponse(null, null, 2), Ship.Ldap.Client.LdapAsn.PasswordPolicy(Ship.Ldap.Client.LdapAsn.PasswordPolicy(null, null, 2)));
        // What OpenLDAP sends for "change after reset": SEQUENCE { [1] 2 }.
        Assert.Equal(2, Ship.Ldap.Client.LdapAsn.PasswordPolicy([0x30, 0x03, 0x81, 0x01, 0x02])!.Error);
        Assert.True(Ship.Ldap.Client.LdapAsn.PasswordPolicy([0x30, 0x05, 0xA0, 0x03, 0x85, 0x01, 0x02])!.MustChange);
        Assert.True(Ship.Ldap.Client.LdapAsn.PasswordPolicy([0x04, 0x01])!.MustChange);
        Assert.False(Ship.Ldap.Client.LdapAsn.PasswordPolicy([0x30, 0x00])!.MustChange);
    }

    [Fact]
    public async Task A_protected_group_that_isnt_found_protects_everyone()
    {
        var server = LdapBroker.Sample(DirectoryFlavor.OpenLdap);
        var logs = new FakeLogCollector();
        var broker = LdapBroker.Create(server, new Dictionary<string, string?> { ["DirectLdap:ProtectedGroups:0"] = "Famliy Admins" }, logs);

        var ann = await broker.Directory.FindRecoveryAccountAsync("ann.other", TestContext.Current.CancellationToken);

        Assert.Equal(1, ann!.AdminCount);
        Assert.Contains(logs.GetSnapshot(), record => record.Id.Id == 3206);
    }

    [Fact]
    public async Task Without_tokenGroups_rights_Active_Directory_groups_come_from_an_in_chain_search()
    {
        var server = LdapBroker.Sample(DirectoryFlavor.ActiveDirectory);
        server.TokenGroupsReadable = false;
        server.AddGroup("Nested", $"CN=Nested,{LdapBroker.Other}", 1302, $"CN={LdapBroker.AdminGroup},{LdapBroker.Other}");
        server[LdapBroker.Jordan(server)].Set("primaryGroupID", "513");
        var broker = LdapBroker.Create(server);
        var admin = await broker.SignInAsync();

        var capabilities = await broker.SendAsync(AdminOperations.Capabilities, admin);
        var jordan = await broker.Directory.FindRecoveryAccountAsync("jordan.langley", TestContext.Current.CancellationToken);

        Assert.True(capabilities.PayloadAs<AdminCapabilities>()!.IsAdmin);
        Assert.Contains(server.SidOf($"CN=Nested,{LdapBroker.Other}"), jordan!.GroupSids!);
        Assert.Contains($"{FakeLdapServer.DomainSid}-513", jordan.GroupSids!);
    }

    [Fact]
    public async Task Recovery_resets_OpenLDAP_passwords_with_the_password_modify_operation()
    {
        var server = LdapBroker.Sample(DirectoryFlavor.OpenLdap);
        var broker = LdapBroker.Create(server);
        var ct = TestContext.Current.CancellationToken;
        var jane = await broker.Directory.FindByLoginAsync("jane.doe", ct);

        var weak = await broker.Directory.ResetPasswordAsync(jane!, "short", ct);
        var reset = await broker.Directory.ResetPasswordAsync(jane!, NewPassword, ct);

        Assert.Equal(Ship.Broker.Core.Recovery.PasswordResetOutcome.Rejected, weak);
        Assert.Equal(Ship.Broker.Core.Recovery.PasswordResetOutcome.Reset, reset);
        Assert.Contains($"PasswordModify {LdapBroker.Jane(server)} service", server.Changes);
    }

    [Fact]
    public async Task OpenLDAP_people_search_leaves_out_disabled_people_and_excluded_groups()
    {
        var server = LdapBroker.Sample(DirectoryFlavor.OpenLdap);
        server.AddUser("old.timer", "Old Timer", $"uid=old.timer,{LdapBroker.Staff}", LdapBroker.Password, 1204, "old@example.test", disabled: true);
        server.AddUser("svc-backup", "Backup Service", $"uid=svc-backup,{LdapBroker.Staff}", LdapBroker.Password, 1205, "backup@example.test");
        server.AddGroup("Service Accounts", $"cn=Service Accounts,{LdapBroker.Other}", 1303);
        server.AddGroup("Robots", $"cn=Robots,{LdapBroker.Other}", 1304, $"uid=svc-backup,{LdapBroker.Staff}");
        server.AddUser("svc-daemon", "Daemon Service", $"uid=svc-daemon,{LdapBroker.Staff}", LdapBroker.Password, 1206, "daemon@example.test");
        server.Add($"cn=Daemons,{LdapBroker.Other}", ("objectClass", ["top", "posixGroup"]), ("cn", ["Daemons"]), ("gidNumber", ["7000"]), ("memberUid", ["svc-daemon"]));
        // In Daemons only as its POSIX primary group (gidNumber), which no memberUid names.
        server.AddUser("svc-cron", "Cron Service", $"uid=svc-cron,{LdapBroker.Staff}", LdapBroker.Password, 1207, "cron@example.test").Set("gidNumber", "7000");
        // Nested two ways the memberOf overlay can't follow: a posixGroup by memberUid, and a groupOfNames inside.
        server[$"cn=Service Accounts,{LdapBroker.Other}"].Set("member", $"cn=Robots,{LdapBroker.Other}", $"cn=Daemons,{LdapBroker.Other}");
        var broker = LdapBroker.Create(server, new Dictionary<string, string?>
        {
            ["People:Enabled"] = "true",
            ["People:ExcludeGroups:0"] = "Service Accounts",
        });
        var session = await broker.SignInAsync("jane.doe");

        var everyone = await broker.SendAsync(PeopleOperations.Search, new PeopleSearchRequest(session, "example"));
        var byName = await broker.SendAsync(PeopleOperations.Search, new PeopleSearchRequest(session, "jordan"));

        Assert.True(everyone.Success, everyone.ErrorMessage);
        Assert.Equal(["Ann Other", "Jane Doe", "Jordan Langley"], everyone.PayloadAs<PeopleSearchResult>()!.People.Select(person => person.Name).Order());
        Assert.Equal(["Jordan Langley"], byName.PayloadAs<PeopleSearchResult>()!.People.Select(person => person.Name));
    }

    [Fact]
    public async Task An_OpenLDAP_entry_without_a_login_name_is_never_an_account()
    {
        var server = LdapBroker.Sample(DirectoryFlavor.OpenLdap);
        server.Add($"cn=Card,{LdapBroker.Staff}", ("objectClass", ["top", "person", "inetOrgPerson"]), ("cn", ["Card"]), ("sn", ["Card"]), ("mail", ["card@example.test"]));
        server[$"cn=Card,{LdapBroker.Staff}"].Password = LdapBroker.Password;
        var broker = LdapBroker.Create(server);
        var admin = await broker.SignInAsync();

        var signIn = await broker.SendAsync(BrokerOperations.SignInWithPassword, new PasswordSignInRequest("card@example.test", LdapBroker.Password, TestBroker.PortalSession));
        var search = await broker.SendAsync(AdminOperations.SearchUsers, new AdminUserSearchRequest(admin, "example"));

        Assert.Equal(BrokerErrorCodes.InvalidCredentials, signIn.ErrorCode);
        Assert.True(search.Success, search.ErrorMessage);
        Assert.DoesNotContain(search.PayloadAs<AdminUserSearchResult>()!.Users, user => user.DisplayName == "Card");
    }

    [Fact]
    public async Task OpenLDAP_registration_creates_a_locked_inetOrgPerson_and_unlocks_it_with_its_password()
    {
        var server = LdapBroker.Sample(DirectoryFlavor.OpenLdap);
        var broker = LdapBroker.Create(server);
        var ct = TestContext.Current.CancellationToken;
        var names = new Ship.Core.Naming.GeneratedAccountNames("new.person", "new.person@example.test", "new.person@example.test", "New Person", "New Person");
        var user = new Ship.Broker.Core.Registration.NewDirectoryUser(LdapBroker.Staff, names, "New", null, "Person", "new@personal.example", "+1 555 0101",
            "1 Main St", "Springfield", "IL", "62701", Ship.Core.Registration.RegistrationForm.FindCountry("US")!, null);

        var taken = await broker.Directory.IsNameTakenAsync(names, LdapBroker.Staff, ct);
        var created = await broker.Directory.CreateDisabledUserAsync(user, ct);
        var lockedAtFirst = server[user.DistinguishedName].Text("pwdAccountLockedTime");
        var password = await broker.Directory.SetInitialPasswordAsync(user.DistinguishedName, NewPassword, ct);
        await broker.Directory.EnableAsync(user.DistinguishedName, ct);
        var entry = server[user.DistinguishedName];
        var otherAttempt = await broker.Directory.DeleteIfCreatedAsync(user with { Marker = "SHIP self-registration someone else" }, ct);
        var cleaned = await broker.Directory.DeleteIfCreatedAsync(user, ct);

        Assert.False(taken);
        Assert.True(created);
        Assert.Equal(OpenLdapFilter.PermanentLock, lockedAtFirst);
        Assert.Equal(Ship.Broker.Core.Registration.InitialPasswordOutcome.Set, password);
        Assert.Equal("new.person", entry.Text("uid"));
        Assert.Contains("inetOrgPerson", entry.Texts("objectClass"));
        Assert.Null(entry.Text("pwdAccountLockedTime"));
        Assert.False(otherAttempt);
        Assert.True(cleaned);
    }

    [Fact]
    public async Task Security_answers_are_written_by_the_service_account_only_on_the_users_own_entry()
    {
        var server = LdapBroker.Sample(DirectoryFlavor.ActiveDirectory);
        var broker = LdapBroker.Create(server);
        var ct = TestContext.Current.CancellationToken;
        var jane = (await broker.Directory.FindByLoginAsync("jane.doe", ct))!;
        var jordan = (await broker.Directory.FindByLoginAsync("jordan.langley", ct))!;

        var asUser = await broker.Directory.WriteResponsesAsync(jane, "pwmResponseSet", "answers", jane, WriteAs.User, ct);
        var asBroker = await broker.Directory.WriteResponsesAsync(jane, "pwmResponseSet", "answers", jane, WriteAs.Broker, ct);
        var adminOutsideOus = await broker.Directory.WriteResponsesAsync(jane, "pwmResponseSet", null, jordan, WriteAs.User, ct);

        Assert.Equal(DirectoryWriteOutcome.InsufficientRights, asUser);
        Assert.Equal(DirectoryWriteOutcome.Written, asBroker);
        Assert.Equal(DirectoryWriteOutcome.InsufficientRights, adminOutsideOus);
        Assert.Equal("answers", server[LdapBroker.Jane(server)].Text("pwmResponseSet"));
    }

    [Fact]
    public async Task Security_answers_can_be_kept_in_SHIPs_own_files_and_admins_clear_them_only_in_the_admin_OUs()
    {
        var server = LdapBroker.Sample(DirectoryFlavor.ActiveDirectory);
        var logs = new FakeLogCollector();
        var broker = LdapBroker.Create(server, new Dictionary<string, string?>
        {
            ["SecurityQuestions:Enabled"] = "true",
            ["SecurityQuestions:Storage"] = "BrokerFiles",
            ["SecurityQuestions:QuestionsToSet"] = "1",
            ["SecurityQuestions:QuestionsToAsk"] = "1",
            ["SecurityQuestions:Questions:0"] = "What street did you grow up on?",
            ["DirectLdap:AdminOus:0"] = LdapBroker.Staff,
        }, logs);
        try
        {
            var admin = await broker.SignInAsync();
            foreach (var user in new[] { "jane.doe", "ann.other" })
            {
                var saved = await broker.SendAsync(QuestionsOperations.Save,
                    new SecurityQuestionsSaveRequest(await broker.SignInAsync(user), [new SecurityAnswer("What street did you grow up on?", "Elm Street")]));
                Assert.True(saved.Success, saved.ErrorMessage);
            }

            var janeFile = Path.Combine(broker.ResponsesFolder, server.SidOf(LdapBroker.Jane(server)) + ".bin");
            var annFile = Path.Combine(broker.ResponsesFolder, server.SidOf(LdapBroker.Ann(server)) + ".bin");
            Assert.True(File.Exists(janeFile));
            Assert.DoesNotContain("What street", System.Text.Encoding.UTF8.GetString(await File.ReadAllBytesAsync(janeFile, TestContext.Current.CancellationToken)), StringComparison.Ordinal);
            Assert.Empty(server.Changes);

            var outside = await broker.SendAsync(AdminOperations.ClearQuestions, new AdminUserRequest(admin, server.IdOf(LdapBroker.Ann(server)).ToString("D")));
            var inside = await broker.SendAsync(AdminOperations.ClearQuestions, new AdminUserRequest(admin, server.IdOf(LdapBroker.Jane(server)).ToString("D")));

            Assert.Equal(AdminErrorCodes.AccessDenied, outside.ErrorCode);
            Assert.True(File.Exists(annFile));
            Assert.Contains(logs.GetSnapshot(), record => record.Id.Id == 3207 && record.Message.Contains("clear security questions", StringComparison.Ordinal));
            Assert.True(inside.Success, inside.ErrorMessage);
            Assert.False(File.Exists(janeFile));
        }
        finally
        {
            if (System.IO.Directory.Exists(broker.KeysFolder))
            {
                System.IO.Directory.Delete(broker.KeysFolder, recursive: true);
            }
        }
    }

    [Fact]
    public async Task People_search_hides_members_of_an_excluded_group_through_their_primary_group_too()
    {
        var server = LdapBroker.Sample(DirectoryFlavor.ActiveDirectory);
        // Active Directory (and Samba) leave the primary group out of memberOf; Jane is only in "Contractors" that way, and
        // Ann through a group nested in it.
        server.AddGroup("Contractors", $"CN=Contractors,{LdapBroker.Other}", 1400);
        server.AddGroup("Temps", $"CN=Temps,{LdapBroker.Other}", 1401);
        server[$"CN=Contractors,{LdapBroker.Other}"].Set("member", $"CN=Temps,{LdapBroker.Other}");
        server[LdapBroker.Jane(server)].Set("primaryGroupID", "1400");
        server[LdapBroker.Ann(server)].Set("primaryGroupID", "1401");
        var broker = LdapBroker.Create(server, new Dictionary<string, string?>
        {
            ["People:Enabled"] = "true",
            ["People:ExcludeGroups:0"] = "Contractors",
        });
        var session = await broker.SignInAsync();

        var everyone = await broker.SendAsync(PeopleOperations.Search, new PeopleSearchRequest(session, "example"));

        Assert.True(everyone.Success, everyone.ErrorMessage);
        Assert.Equal(["Jordan Langley"], everyone.PayloadAs<PeopleSearchResult>()!.People.Select(person => person.Name));
    }

    [Fact]
    public async Task Groups_computers_OUs_and_the_attribute_editor_are_refused_before_the_directory_is_asked()
    {
        var server = LdapBroker.Sample(DirectoryFlavor.ActiveDirectory);
        var logs = new FakeLogCollector();
        var broker = LdapBroker.Create(server, new Dictionary<string, string?> { ["DirectLdap:AdminOus:0"] = LdapBroker.Staff }, logs);
        var admin = await broker.SignInAsync();
        var jane = server.IdOf(LdapBroker.Jane(server)).ToString("D");
        var group = server.IdOf($"CN={LdapBroker.AdminGroup},{LdapBroker.Other}").ToString("D");

        var capabilities = (await broker.SendAsync(AdminOperations.Capabilities, admin)).PayloadAs<AdminCapabilities>()!;
        BrokerResponse[] refused =
        [
            await broker.SendAsync(AdminObjectOperations.Children, new AdminChildrenRequest(admin, null, ContainersOnly: true)),
            await broker.SendAsync(AdminObjectOperations.Attributes, new AdminObjectRequest(admin, jane)),
            await broker.SendAsync(AdminObjectOperations.ChangeMembership, new AdminMembershipChangeRequest(admin, [group], [jane], Add: true)),
            await broker.SendAsync(AdminObjectOperations.ChangeAttributes, new AdminAttributeChangeRequest(admin, jane, [new AdminAttributeEdit("description", [], ["x"])])),
        ];
        var user = await broker.SendAsync(AdminOperations.GetUser, new AdminUserRequest(admin, jane));

        Assert.True(capabilities.IsAdmin);
        Assert.False(capabilities.DirectoryObjects);
        Assert.All(refused, response => Assert.Equal(AdminErrorCodes.ObjectsUnavailable, response.ErrorCode));
        Assert.Equal(refused.Length, logs.GetSnapshot().Count(record => record.Id.Id == 7104));
        Assert.Empty(server.Changes);
        Assert.True(user.Success, user.ErrorMessage);
    }

    [Fact]
    public async Task Authenticators_are_kept_in_SHIPs_own_files_and_admins_reset_them_only_in_the_admin_OUs()
    {
        var server = LdapBroker.Sample(DirectoryFlavor.ActiveDirectory);
        var logs = new FakeLogCollector();
        var broker = LdapBroker.Create(server, new Dictionary<string, string?>
        {
            ["Authenticator:Enabled"] = "true",
            ["DirectLdap:AdminOus:0"] = LdapBroker.Staff,
        }, logs);
        try
        {
            var admin = await broker.SignInAsync();
            var janeSecret = await SetUpAuthenticatorAsync(broker, "jane.doe");
            await SetUpAuthenticatorAsync(broker, "ann.other");
            var janeFile = Path.Combine(broker.AuthenticatorFolder, server.SidOf(LdapBroker.Jane(server)) + ".bin");
            var annFile = Path.Combine(broker.AuthenticatorFolder, server.SidOf(LdapBroker.Ann(server)) + ".bin");

            Assert.True(File.Exists(janeFile));
            Assert.DoesNotContain(janeSecret, await File.ReadAllTextAsync(janeFile, TestContext.Current.CancellationToken), StringComparison.OrdinalIgnoreCase);
            Assert.Empty(server.Changes);
            var signIn = await broker.SendAsync(BrokerOperations.SignInWithPassword, new PasswordSignInRequest("jane.doe", LdapBroker.Password, TestBroker.PortalSession));
            Assert.NotNull(signIn.PayloadAs<SignInResult>()!.SecondFactor);

            var outside = await broker.SendAsync(AdminOperations.ResetAuthenticator, new AdminUserRequest(admin, server.IdOf(LdapBroker.Ann(server)).ToString("D")));
            var inside = await broker.SendAsync(AdminOperations.ResetAuthenticator, new AdminUserRequest(admin, server.IdOf(LdapBroker.Jane(server)).ToString("D")));

            Assert.Equal(AdminErrorCodes.AccessDenied, outside.ErrorCode);
            Assert.True(File.Exists(annFile));
            Assert.Contains(logs.GetSnapshot(), record => record.Id.Id == 3207 && record.Message.Contains("reset authenticator app", StringComparison.Ordinal));
            Assert.True(inside.Success, inside.ErrorMessage);
            Assert.False(File.Exists(janeFile));

            // With /config/keys lost there's nothing left to remove, and the reset (which the portal needs to let her in again) still works.
            System.IO.Directory.Delete(broker.AuthenticatorFolder, recursive: true);
            admin = await broker.SignInAsync();
            var afterLoss = await broker.SendAsync(AdminOperations.ResetAuthenticator, new AdminUserRequest(admin, server.IdOf(LdapBroker.Jane(server)).ToString("D")));
            Assert.True(afterLoss.Success, afterLoss.ErrorMessage);
        }
        finally
        {
            if (System.IO.Directory.Exists(broker.KeysFolder))
            {
                System.IO.Directory.Delete(broker.KeysFolder, recursive: true);
            }
        }
    }

    [Fact]
    public async Task Authenticators_are_never_kept_in_an_attribute_SHIP_cant_check_users_cant_write()
    {
        var server = LdapBroker.Sample(DirectoryFlavor.ActiveDirectory);
        var file = new Ship.Broker.Core.Settings.InMemoryPolicyFile("""{ "Admin": { "Group": "SHIP Admins" } }""");
        var broker = LdapBroker.Create(server, policyFile: file);
        var admin = await broker.SignInAsync();
        var version = (await broker.SendAsync(SettingsOperations.Get, new SettingsGetRequest(admin, "Authenticator"))).PayloadAs<SettingsOverview>()!.Details[0].Version;

        var saved = (await broker.SendAsync(SettingsOperations.Update, new SettingsUpdateRequest(admin, "Authenticator", version,
            System.Text.Json.JsonSerializer.SerializeToElement(new { Enabled = true, Storage = "DirectoryAttribute" })))).PayloadAs<SettingsUpdateResult>()!;

        Assert.False(saved.Saved);
        Assert.Contains(saved.Errors, error => error.Field == "Storage" && error.Message.Contains("direct LDAP", StringComparison.OrdinalIgnoreCase));

        // Set by hand in policy.json anyway: sign-in is refused rather than trusting the attribute.
        var edited = LdapBroker.Create(server, new Dictionary<string, string?> { ["Authenticator:Enabled"] = "true", ["Authenticator:Storage"] = "DirectoryAttribute" });
        var signIn = await edited.SendAsync(BrokerOperations.SignInWithPassword, new PasswordSignInRequest("jane.doe", LdapBroker.Password, TestBroker.PortalSession));

        Assert.Equal(AuthenticatorErrorCodes.Unavailable, signIn.ErrorCode);
        Assert.DoesNotContain(server.Changes, change => change.Contains("pwmOtpSecret", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public async Task With_fresh_sign_ins_off_the_direct_LDAP_rules_still_need_one()
    {
        var file = new Ship.Broker.Core.Settings.InMemoryPolicyFile("""{ "Admin": { "Group": "SHIP Admins", "RequireFreshSignIn": false } }""");
        var broker = LdapBroker.Create(LdapBroker.Sample(DirectoryFlavor.ActiveDirectory), policyFile: file);
        var admin = await broker.SignInAsync();
        ((Microsoft.Extensions.Time.Testing.FakeTimeProvider)broker.Time).Advance(TimeSpan.FromHours(2));
        var version = (await broker.SendAsync(SettingsOperations.Get, new SettingsGetRequest(admin, "DirectLdap"))).PayloadAs<SettingsOverview>()!.Details[0].Version;

        var update = await broker.SendAsync(SettingsOperations.Update, new SettingsUpdateRequest(admin, "DirectLdap", version,
            System.Text.Json.JsonSerializer.SerializeToElement(new { RecoveryEmailAttribute = "description" })));
        var reset = await broker.SendAsync(SettingsOperations.Reset, new SettingsResetRequest(admin, "DirectLdap", version));

        Assert.Equal(AdminErrorCodes.ReauthenticationRequired, update.ErrorCode);
        Assert.Equal(AdminErrorCodes.ReauthenticationRequired, reset.ErrorCode);
    }

    [Fact]
    public async Task Push_destinations_are_never_kept_in_an_attribute_in_direct_ldap_mode()
    {
        var server = LdapBroker.Sample(DirectoryFlavor.ActiveDirectory);
        var file = new Ship.Broker.Core.Settings.InMemoryPolicyFile("""{ "Admin": { "Group": "SHIP Admins" } }""");
        var broker = LdapBroker.Create(server, policyFile: file);
        var admin = await broker.SignInAsync();
        var version = (await broker.SendAsync(SettingsOperations.Get, new SettingsGetRequest(admin, "PushChannels"))).PayloadAs<SettingsOverview>()!.Details[0].Version;

        var saved = (await broker.SendAsync(SettingsOperations.Update, new SettingsUpdateRequest(admin, "PushChannels", version,
            System.Text.Json.JsonSerializer.SerializeToElement(new { Storage = "DirectoryAttribute", Attribute = "extensionAttribute10" })))).PayloadAs<SettingsUpdateResult>()!;

        Assert.False(saved.Saved);
        Assert.Contains(saved.Errors, error => error.Field == "Storage" && error.Message.Contains("direct LDAP", StringComparison.OrdinalIgnoreCase));
    }

    [Theory]
    [InlineData(DirectoryFlavor.ActiveDirectory, "otherMailbox")]
    [InlineData(DirectoryFlavor.OpenLdap, "mailAlternateAddress")]
    public async Task A_new_recovery_email_is_written_by_the_service_account_only_once_its_code_comes_back(DirectoryFlavor flavor, string attribute)
    {
        const string address = "jane@personal.example";
        var server = LdapBroker.Sample(flavor);
        var mailer = new FakeMailer();
        var policy = new Dictionary<string, string?>
        {
            ["Profile:EditableAttributes:0"] = "otherMailbox",
            ["Profile:BrokerWritableAttributes:0"] = "otherMailbox",
            ["Profile:VerifyRecoveryEmail"] = "Required",
        };
        if (flavor == DirectoryFlavor.OpenLdap)
        {
            policy["DirectLdap:RecoveryEmailAttribute"] = attribute;
        }

        var broker = LdapBroker.Create(server, policy, services: services => services.AddSingleton<IBrokerMailer>(mailer));
        var session = await broker.SignInAsync("jane.doe");

        var direct = await broker.SendAsync(ProfileOperations.Update, new ProfileUpdateRequest(session, new Dictionary<string, string?> { ["otherMailbox"] = address }));
        var sent = await broker.SendAsync(ContactVerificationOperations.SendProfileCode, new ContactCodeRequest(session, ProfileAttributes.RecoveryEmail, address));
        var mail = await mailer.NextAsync();

        Assert.Equal(ProfileErrorCodes.VerificationRequired, direct.ErrorCode);
        Assert.True(sent.Success, sent.ErrorMessage);
        Assert.Equal(address, mail.To);
        Assert.Null(server[LdapBroker.Jane(server)].Text(attribute));

        var confirmed = await broker.SendAsync(ContactVerificationOperations.ConfirmProfile,
            new ContactConfirmRequest(session, ProfileAttributes.RecoveryEmail, address, FakeMailer.CodeIn(mail)));

        Assert.True(confirmed.Success, confirmed.ErrorMessage);
        Assert.Equal(address, server[LdapBroker.Jane(server)].Text(attribute));
    }

    /// <summary>Sets up an authenticator for <paramref name="username"/> in My profile, as the portal does; returns its secret as shown.</summary>
    private static async Task<string> SetUpAuthenticatorAsync(LdapBroker broker, string username)
    {
        var session = await broker.SignInAsync(username);
        var setup = (await broker.SendAsync(AuthenticatorOperations.BeginSetup, session)).PayloadAs<AuthenticatorSetup>()!;
        var code = Totp.Compute(Base32.Decode(setup.Secret)!, Totp.StepAt(broker.Time.GetUtcNow()));
        var saved = await broker.SendAsync(AuthenticatorOperations.ConfirmSetup, new AuthenticatorConfirmRequest(session, code));
        Assert.True(saved.Success, saved.ErrorMessage);
        return setup.Secret;
    }
}
