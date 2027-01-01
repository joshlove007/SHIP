using Microsoft.Extensions.DependencyInjection;
using Ship.Broker.Core;
using Ship.Broker.Core.Mail;
using Ship.Ldap;
using Ship.Portal.DirectLdap;
using Ship.Tests.Broker;
using Ship.Tests.Ldap;

namespace Ship.Tests.Hosting;

/// <summary>
/// Not a test: serves the whole portal against the fake directory on http://127.0.0.1:5400 (or $SHIP_DEV_PORT) for clicking through the UI.
/// Settings (/settings) can be clicked through too: saved changes stay in memory and apply at once.
/// Run it with <c>dotnet test --project tests/Ship.Tests -- --filter-method "*Serve_the_portal_for_manual_testing*" --xunit-info --explicit only</c>
/// and stop it with Ctrl+C. Sign in as jordan.langley (an admin) or ann.example with <see cref="FakeDirectory.Password"/>;
/// one-time codes are written to %TEMP%\ship-dev-mail.txt. Security questions are on: set them up in My profile, then try
/// Forgot password with a code, the questions, or (for dana.admin, a protected account) both. People search is on, with a small org
/// chart around jordan.langley. The directory admin console has a small domain tree with groups, computers, OUs and an
/// attribute schema, and a "Big Group" with 2,500 members. The computer WS-ANN has a LAPS password and BitLocker recovery
/// keys to show (try "Find a BitLocker recovery key" with 1A2B3C4D). Bob Locked reports to Ann Example (the Organization
/// tab), and Dana Admin has a fine-grained password policy (the rules the reset dialog shows). The New menus create users,
/// groups, OUs, contacts and computers in it, with a "Staff" user template and a "Team group" template (Settings, Object
/// templates). The Queries page has something for most built-in queries to find. The Deleted page lists a deleted user and a
/// deleted OU with an account in it, to restore (deleting objects in the console adds to it). Every object page has a
/// Permissions tab; the Groups OU's shows a delegation to Staff to take back and a risky entry, and Delegate control works on
/// OUs (not on Staff, which holds krbtgt). A user's Overview shows their sign-ins on three domain controllers (one of them
/// down); Bob Locked's has lockouts to trace to a phone.
/// A new recovery email (My profile, Create an account) is confirmed with a code from that file too, and so is a push channel
/// (ntfy or Gotify, in My profile; Forgot password then offers a code on the phone).
/// My profile lists where you're signed in (sign in from a second browser to see two), and security emails in that file
/// (a password reset by an admin or with Forgot password, a changed recovery email) carry a "Wasn't me" link.
/// Authenticator apps are on and required for admins, so jordan.langley sets one up while signing in;
/// any authenticator app (or <c>oathtool --totp -b KEY</c>) works with the key the setup page shows.
/// Password rules are on (at least 12 characters, no names or "example", strength Fair or better); the breach check knows
/// "Password123!" and "Brand-New-Pass-1" as breached. The Activity page lists what the broker logged since it started (as it
/// would read the Application log on a DC), and the History tabs of Ann Example and the Staff group have replication metadata.
/// The helpdesk (/helpdesk) is on for kim.helpdesk: Ann Example and Bob Locked can be helped after a code (in the mail file),
/// and set-password links (in the mail file too) open on this harness. Security notices (a sign-in from a new browser too) and
/// password expiry reminders (pat.expiring and sam.soon) are written to the mail file as well; Settings, Notifications previews them.
/// Stale accounts (Manage) lists a few unused users and computers to disable, move, note or delete (Backup Agent is exempt), and has one
/// report-only scheduled report (its email is in the mail file); Reports shows enrollment, usage since start, expiring passwords and stale accounts.
/// Family accounts are on: Jordan is the parent of Emma and Leo in OU=Kids (My family on Home), Mia's parent is Ann, and the
/// console's Family page creates kids from the Kid template, sets schedules (bedtime is allowed) and offers to create the Kids policy.
/// With $SHIP_DEV_HOME=1 it starts in Home mode (Add a person, the plain person page).
/// </summary>
public class DevHarness
{
    [Fact(Explicit = true)]
    public async Task Serve_the_portal_for_manual_testing()
    {
        // SHIP_DEV_PORT lets several worktrees run a harness at once; the channel uses the next port up.
        var port = int.TryParse(Environment.GetEnvironmentVariable("SHIP_DEV_PORT"), out var configured) ? configured : 5400;
        var policy = new Dictionary<string, string?>
        {
            ["Admin:Group"] = FakeDirectory.AdminGroup,
            ["Registration:Enabled"] = "true",
            ["Registration:CreateIn"] = "OU=Registered,DC=example,DC=test",
            ["Registration:UpnSuffix"] = "example.test",
            ["Registration:VerifyRecoveryEmail"] = "Required",
            ["Recovery:Enabled"] = "true",
            ["Recovery:AllowedOus:0"] = "OU=Staff,DC=example,DC=test",
            ["Recovery:AllowedOus:1"] = "CN=Users,DC=example,DC=test",
            ["Recovery:EmailCode"] = "Optional",
            ["Recovery:SecurityQuestions"] = "Optional",
            ["Recovery:Authenticator"] = "Optional",
            ["Recovery:Profiles:0:Name"] = "Administrators",
            ["Recovery:Profiles:0:Groups:0"] = "Domain Admins",
            ["Recovery:Profiles:0:AllowProtectedAccounts"] = "true",
            ["Recovery:Profiles:0:EmailCode"] = "Required",
            ["Recovery:Profiles:0:SecurityQuestions"] = "Required",
            ["SecurityQuestions:Enabled"] = "true",
            ["SecurityQuestions:PromptAfterSignIn"] = "true",
            ["SecurityQuestions:AllowCustomQuestions"] = "true",
            ["SecurityQuestions:QuestionsToSet"] = "3",
            ["SecurityQuestions:Questions:0"] = "What street did you grow up on?",
            ["SecurityQuestions:Questions:1"] = "What was the name of your first pet?",
            ["SecurityQuestions:Questions:2"] = "What was the name of your first school?",
            ["SecurityQuestions:Questions:3"] = "In what city were you born?",
            ["SecurityQuestions:Questions:4"] = "What was the make of your first car?",
            // Authenticator apps: admins (jordan.langley, dana.admin) set one up while signing in; ann.example may in My profile.
            ["Authenticator:Enabled"] = "true",
            ["Authenticator:SignIn"] = "RequiredForAdmins",
            // Passkeys: add one in My profile (open the harness as http://localhost, which browsers treat as secure).
            ["Passkeys:Enabled"] = "true",
            ["Passkeys:SiteAddress"] = $"http://localhost:{port}",
            // Settings: every section has something to look at; mail "sends" to the file below.
            ["Mail:Host"] = "mail.example.test",
            ["Mail:From"] = "ship@example.test",
            ["Mail:Username"] = "ship@example.test",
        // Settings, Emails: one email with its own wording. "Forgot your username?" with jordan@personal.example sends it.
        ["MailTemplates:Templates:0:Mail"] = "UsernameReminder",
        ["MailTemplates:Templates:0:Subject"] = "Your username for the family network",
            ["Profile:EditableAttributes:0"] = "otherMailbox",
            ["Profile:EditableAttributes:1"] = "mobile",
            ["Profile:VerifyRecoveryEmail"] = "Required",
            ["People:Enabled"] = "true",
            ["People:ExcludeGroups:0"] = FakeDirectory.ServiceAccountsGroup,
            // App tiles on Home: Jordan sees the family's apps and the router (Parents); Jellyfin and Wi-Fi use the same password.
            ["AppTiles:AllowPrivateNetwork"] = "true",
            ["AppTiles:Tiles:0:Name"] = "Jellyfin",
            ["AppTiles:Tiles:0:Url"] = "https://jellyfin.example.test",
            ["AppTiles:Tiles:0:Description"] = "Movies and TV",
            ["AppTiles:Tiles:0:Category"] = "Media",
            ["AppTiles:Tiles:0:Icon"] = "builtin:movie",
            ["AppTiles:Tiles:0:UsesPassword"] = "true",
            ["AppTiles:Tiles:1:Name"] = "Immich",
            ["AppTiles:Tiles:1:Url"] = "https://photos.example.test",
            ["AppTiles:Tiles:1:Description"] = "Family photos",
            ["AppTiles:Tiles:1:Category"] = "Media",
            ["AppTiles:Tiles:1:Icon"] = "builtin:photo",
            ["AppTiles:Tiles:2:Name"] = "Vaultwarden",
            ["AppTiles:Tiles:2:Url"] = "https://vault.example.test",
            ["AppTiles:Tiles:2:Description"] = "Passwords",
            ["AppTiles:Tiles:2:Category"] = "Tools",
            ["AppTiles:Tiles:2:Icon"] = "builtin:password",
            ["AppTiles:Tiles:2:Groups:0"] = "Family",
            ["AppTiles:Tiles:3:Name"] = "Wi-Fi",
            ["AppTiles:Tiles:3:Url"] = "http://192.168.1.2",
            ["AppTiles:Tiles:3:Description"] = "Guest network and devices",
            ["AppTiles:Tiles:3:Category"] = "Tools",
            ["AppTiles:Tiles:3:Icon"] = "builtin:wifi",
            ["AppTiles:Tiles:3:UsesPassword"] = "true",
            ["AppTiles:Tiles:4:Name"] = "Router",
            ["AppTiles:Tiles:4:Url"] = "http://192.168.1.1",
            ["AppTiles:Tiles:4:Category"] = "Tools",
            ["AppTiles:Tiles:4:Groups:0"] = "Parents",
            ["AppTiles:Tiles:5:Name"] = "Organizr",
            ["AppTiles:Tiles:5:Url"] = "https://organizr.example.test",
            ["AppTiles:Tiles:5:Groups:0"] = "Kids",
            // Password rules on every new-password form; the breach check asks an in-memory stand-in, never the internet.
            ["PasswordRules:MinimumLength"] = "12",
            ["PasswordRules:RejectAccountNames"] = "true",
            ["PasswordRules:MaxCharacterRun"] = "3",
            ["PasswordRules:MinimumStrength"] = "Fair",
            ["PasswordRules:BannedWords:0"] = "example",
            ["PasswordRules:RejectSeasonsWithYears"] = "true",
            ["PasswordRules:BreachCheck"] = "Online",
            // Object templates for the New wizards: users land in Staff with a company and the Staff group.
            ["AdminTemplates:Templates:0:Name"] = "Staff",
            ["AdminTemplates:Templates:0:DefaultOu"] = "OU=Staff,DC=example,DC=test",
            ["AdminTemplates:Templates:0:UpnSuffix"] = "example.test",
            ["AdminTemplates:Templates:0:Attributes:0:Attribute"] = "company",
            ["AdminTemplates:Templates:0:Attributes:0:Value"] = "Example Ltd",
            ["AdminTemplates:Templates:0:Groups:0"] = "Staff",
            ["AdminTemplates:Templates:1:Name"] = "Team group",
            ["AdminTemplates:Templates:1:Kind"] = "Group",
            ["AdminTemplates:Templates:1:DefaultOu"] = "OU=Groups,DC=example,DC=test",
            ["AdminTemplates:Templates:1:GroupScope"] = "Universal",
            // Copy, rename, move and delete: an OU can be deleted with what's inside, to click through that too.
            ["AdminLifecycle:AllowSubtreeDelete"] = "true",
            // The helpdesk: kim.helpdesk helps people in OU=Staff; set-password links come back to this harness (Notifications:PortalAddress).
            ["Helpdesk:Enabled"] = "true",
            ["Helpdesk:Groups:0"] = FakeDirectory.HelpdeskGroup,
            ["Helpdesk:ScopeOus:0"] = "OU=Staff,DC=example,DC=test",
            ["Helpdesk:AllowTypedPassword"] = "true",
            // Notifications: security notices (a new browser too) and password expiry reminders go to the mail file.
            ["Notifications:NewSignIn"] = "true",
            ["Notifications:RemindersEnabled"] = "true",
            ["Notifications:ReminderOus:0"] = "OU=Staff,DC=example,DC=test",
            ["Notifications:PortalAddress"] = $"http://127.0.0.1:{port}",
            // Push channels: ntfy and Gotify for My profile and Forgot password; messages go to the mail file, never the network.
            ["PushChannels:NtfyEnabled"] = "true",
            ["PushChannels:GotifyEnabled"] = "true",
            ["PushChannels:GotifyServer"] = "https://gotify.example.test",
            ["Recovery:PushCode"] = "Optional",
            // Stale accounts: a report-only schedule (one report is written at start), mailed to the file; "Never clean up" is exempt.
            ["Cleanup:ScheduleEnabled"] = "true",
            ["Cleanup:ReportTo:0"] = "it@example.test",
            ["Cleanup:ExcludeGroups:0"] = "Never clean up",
            // Family accounts: Jordan's kids in OU=Kids get My family, schedules and bedtime; New kid uses the Kid template.
            ["Family:Enabled"] = "true",
            ["Family:KidOus:0"] = FakeDirectory.KidsOu,
            ["Family:ParentsCanManage"] = "true",
            ["Family:Bedtime"] = "true",
            ["Family:Template"] = "Kid",
            ["AdminTemplates:Templates:2:Name"] = "Kid",
            ["AdminTemplates:Templates:2:DefaultOu"] = FakeDirectory.KidsOu,
            ["AdminTemplates:Templates:2:UpnSuffix"] = "example.test",
            ["AdminTemplates:Templates:2:Groups:0"] = "Kids",
            ["AdminTemplates:Templates:2:MustChangePassword"] = "false",
        };
        // SHIP_DEV_DOCK_HOST=http://127.0.0.1:5862 pairs a local test host page (a static page that frames the harness and
        // speaks the Dock protocol) with every capability and the console.
        if (Environment.GetEnvironmentVariable("SHIP_DEV_DOCK_HOST") is { Length: > 0 } dockHost)
        {
            policy["Dock:Hosts:0:Origin"] = dockHost;
            policy["Dock:Hosts:0:Name"] = "Test host";
            foreach (var (token, i) in Ship.Core.Dock.DockProtocol.Capabilities.All.Select((token, i) => (token, i)))
            {
                policy[$"Dock:Hosts:0:Capabilities:{i}"] = token;
            }

            foreach (var (name, i) in Ship.Core.Dock.DockProtocol.SurfaceNames.All.Select((name, i) => (name, i)))
            {
                policy[$"Dock:Hosts:0:Surfaces:{i}"] = name;
            }

            policy["Dock:Hosts:0:Search"] = "PagesAndDirectory";
            policy["Dock:Hosts:0:AllowConsole"] = "true";
            policy["Dock:Hosts:0:AccountPages"] = "true";
            // SHIP_DEV_DOCK_FULLAPP=1: everything works in that host's frame (Dock 1.3), to click through framed changes.
            if (Environment.GetEnvironmentVariable("SHIP_DEV_DOCK_FULLAPP") == "1")
            {
                policy["Dock:Hosts:0:FullApp"] = "true";
                policy["Dock:Hosts:0:SecurityPhrase"] = "blue harbor lantern";
            }
        }

        // SHIP_DEV_CONFIRM_OFF=1: "Confirm it's you" off and every group following it, so nothing asks after sign-in.
        if (Environment.GetEnvironmentVariable("SHIP_DEV_CONFIRM_OFF") == "1")
        {
            policy["Admin:ConfirmItsYou"] = "false";
            foreach (var group in new[] { "ProtectedAccounts", "TrustSettings", "TakeoverSettings", "Secrets", "AppSecrets", "AccountSecurity" })
            {
                policy[$"Admin:Confirm{group}"] = "Follow";
            }
        }

        using var push = new FakePush
        {
            OnCall = call => File.AppendAllText(
                Path.Combine(Path.GetTempPath(), "ship-dev-mail.txt"), $"--- {DateTime.Now:T} push to {call.Uri.Host}: {call.Headers.GetValueOrDefault("Title")}\n{call.Body}\n"),
        };
        var factory = new PortalFactory(
            ("Ship:Hosting:HttpPort", port.ToString(System.Globalization.CultureInfo.InvariantCulture)),
            ("Ship:Broker:ChannelPort", (port + 1).ToString(System.Globalization.CultureInfo.InvariantCulture)),
            ("Ship:Hosting:ListenAddress", "127.0.0.1"));
        factory.UseKestrel();
        // The Activity page reads what the broker logs while you click around, as it reads the Application log on a DC.
        using var auditLog = new FakeAuditLog(TimeProvider.System);
        Ship.Broker.Core.Hygiene.CleanupRuns? cleanup = null;
        await using var portal = await PortalWithBroker.StartAsync(
            policy: policy,
            brokerServices: services =>
            {
                auditLog.Register(services);
                services.AddSingleton<IBrokerMailer>(new FileMailer());
                services.AddMailPasswordStore(new FakeMailPasswordStore());
                push.Register(services);
                services.AddSingleton<Ship.Broker.Core.Authenticator.IAuthenticatorStore>(new FakeAuthenticatorFiles());
                services.AddSingleton<Ship.Broker.Core.PasswordQuality.IPwnedPasswordsRange>(
                    new FakePwnedPasswords().Add("password", 9_000_000).Add("Password123!", 120_000).Add("Brand-New-Pass-1", 3));
            },
            factory: factory,
            brokerBuilt: provider =>
            {
                _ = provider.GetRequiredService<Ship.Broker.Core.Notifications.NotificationWorker>().RunAsync(TestContext.Current.CancellationToken);
                cleanup = provider.GetRequiredService<Ship.Broker.Core.Hygiene.CleanupRuns>();
                _ = provider.GetRequiredService<Ship.Broker.Core.Family.FamilyWorker>().RunAsync(TestContext.Current.CancellationToken);
                // SHIP_DEV_SECURE_LINK=1: a "Wasn't me" link for Jordan in the mail file, to click through /secure-account.
                if (Environment.GetEnvironmentVariable("SHIP_DEV_SECURE_LINK") == "1")
                {
                    var token = provider.GetRequiredService<Ship.Broker.Core.SecureAccount.SecureAccountLinks>().CreateToken(FakeDirectory.Jordan, TimeSpan.FromDays(1));
                    File.AppendAllText(Path.Combine(Path.GetTempPath(), "ship-dev-mail.txt"),
                        $"--- {DateTime.Now:T} Wasn't me link for jordan.langley\nhttp://127.0.0.1:{port}/secure-account?t={Uri.EscapeDataString(token)}\n");
                }
            });
        // Groups, computers and OUs come with the fake directory; one big group shows ranged membership and paging.
        portal.Directory.AddBigGroup(2500);
        // Everyone so far signed in lately; the stale accounts are the ones the samples below add.
        portal.Directory.MarkAllSignedIn(DateTimeOffset.UtcNow.AddDays(-2));
        // WS-ANN has a Windows LAPS password (encrypted, decrypted "as the admin") and two BitLocker keys; DC01 has one key SHIP won't show.
        var now = DateTimeOffset.UtcNow;
        portal.Directory.SetEncryptedLaps(FakeDirectory.WorkstationId, "Administrator", "Kq7#vB2m-Lp9@xR4", now.AddDays(-3), now.AddDays(27));
        portal.Directory.AddBitLockerKey(FakeDirectory.WorkstationId, Guid.Parse("1a2b3c4d-5e6f-4a1b-9c2d-3e4f5a6b7c8d"), now.AddDays(-200),
            "123456-234567-345678-456789-567890-678901-789012-890123");
        portal.Directory.AddBitLockerKey(FakeDirectory.WorkstationId, Guid.Parse("9f8e7d6c-5b4a-4c3d-8e2f-1a0b9c8d7e6f"), now.AddDays(-12),
            "654321-765432-876543-987654-098765-109876-210987-321098");
        portal.Directory.AddBitLockerKey(FakeDirectory.DomainControllerId, Guid.Parse("0badc0de-0000-4000-8000-000000000001"), now.AddDays(-400),
            "111111-222222-333333-444444-555555-666666-777777-888888");
        // Two passwords expire soon (Settings, Notifications, Preview reminders).
        portal.Directory.AddExpiring("3101", "pat.expiring", now.AddDays(3));
        portal.Directory.AddExpiring("3102", "sam.soon", now.AddHours(20));
        // The Queries page finds a locked-out user, an expiring password, an old Windows, an inactive account and so on.
        portal.Directory.AddQuerySamples(DateTimeOffset.UtcNow);
        // Ann has details a copy takes (Copy on her page), and an empty OU and a small one can be deleted.
        var ann = portal.Directory.Object(FakeDirectory.Ann.Summary.Id);
        ann.Values["title"] = ["Engineer"];
        ann.Values["department"] = ["IT"];
        ann.Values["l"] = ["Springfield"];
        ann.Values["profilePath"] = [@"\\files\profiles\ann.example"];
        ann.Values["manager"] = [FakeDirectory.JordanAsTarget.DistinguishedName];
        portal.Directory.AddOu("OU=Empty," + FakeDirectory.DomainDn, protectedFromDeletion: true);
        portal.Directory.AddOu("OU=Old projects," + FakeDirectory.DomainDn);
        portal.Directory.AddObjectUser("CN=Old Account,OU=Old projects," + FakeDirectory.DomainDn, "old.account");
        // The Deleted page (AD Recycle Bin) has a deleted user and a deleted OU with an account in it to restore.
        var closed = portal.Directory.AddOu("OU=Closed projects," + FakeDirectory.DomainDn);
        portal.Directory.AddObjectUser("CN=Past Consultant,OU=Closed projects," + FakeDirectory.DomainDn, "past.consultant");
        portal.Directory.MarkDeleted(closed, now.AddDays(-3));
        portal.Directory.MarkDeleted(portal.Directory.AddObjectUser("CN=Leaver Example,OU=Staff," + FakeDirectory.DomainDn, "leaver.example"), now.AddDays(-12));
        // Permissions: the Groups OU has a delegation to Staff (reset passwords) to take back, and a risky entry the tab marks.
        var staffSid = FakeDirectory.DomainSid + "-3110";
        portal.Directory.SetPermissions(FakeDirectory.GroupsOuId, FakeDirectory.DomainSid + "-512",
        [
            .. portal.Directory.DefaultEntries(FakeDirectory.GroupsOuId).Where(entry => !entry.IsInherited),
            Ship.Broker.Core.AdminDelegation.AccessEntry.Allow(FakeDirectory.Ann.Summary.Sid, Ship.Broker.Core.AdminDelegation.AccessRights.WriteDac, 0),
            Ship.Broker.Core.AdminDelegation.AccessEntry.Allow(staffSid, Ship.Broker.Core.AdminDelegation.AccessRights.ControlAccess, 0x0A, FakeDirectory.ResetPasswordRight, FakeDirectory.UserClass),
            Ship.Broker.Core.AdminDelegation.AccessEntry.Allow(staffSid, 0x30, 0x0A, FakeDirectory.PwdLastSetAttribute, FakeDirectory.UserClass),
            .. portal.Directory.DefaultEntries(FakeDirectory.GroupsOuId).Where(entry => entry.IsInherited),
        ]);
        // Sign-ins and lockouts: three DCs, one of them down. Bob Locked was locked out from a phone with an old password, and a
        // scheduled task on a server and a laptop on Wi-Fi try it too; Ann's newest sign-in is on DC2, days after the replicated one.
        AddSignInSamples(portal.Directory, now);
        portal.Directory.Add("1201", "dana.admin", "dana@personal.example", adminCount: 1, groups: [FakeDirectory.DomainUsers, FakeDirectory.DomainAdmins]);
        // The History tab has replication metadata to show for Ann and the Staff group, including a removed member.
        portal.Directory.AddHistorySamples(now);
        // The helpdesk: kim.helpdesk can help Ann and Bob (Jordan is an admin, Dana protected), checking them by code or questions.
        var kim = portal.Directory.Add("1500", "kim.helpdesk", "kim@personal.example", groups: [FakeDirectory.DomainUsers, FakeDirectory.Helpdesk], container: "OU=IT,DC=example,DC=test");
        portal.Directory.GroupMembers[FakeDirectory.HelpdeskGroup] = [kim.Sid];
        portal.Directory.GroupMembers["Family"] = [FakeDirectory.Jordan.Sid];
        portal.Directory.GroupMembers["Parents"] = [FakeDirectory.Jordan.Sid];
        portal.Directory.AddHelpdeskTarget(FakeDirectory.Ann, "ann@personal.example");
        portal.Directory.AddHelpdeskTarget(FakeDirectory.LockedBob, "bob@personal.example");
        portal.Directory.AddHelpdeskTarget(FakeDirectory.JordanAsTarget, FakeDirectory.JordanRecoveryEmail, groups: [FakeDirectory.DomainUsers, FakeDirectory.AdminGroupSid]);
        // A few people have photos; the rest show their initials.
        portal.Directory.PeoplePhotos[FakeDirectory.Ada.Id] = (TestPng.Gradient(96, (124, 58, 237), (236, 72, 153)), TestPng.Gradient(256, (124, 58, 237), (236, 72, 153)));
        portal.Directory.PeoplePhotos[FakeDirectory.Alan.Id] = (TestPng.Gradient(96, (14, 165, 233), (16, 185, 129)), null);
        AddStaleSamples(portal.Directory, now);
        AddFamilySamples(portal.Directory, now);
        // SHIP_DEV_HOME=1 starts in Home mode, with the People OU and the household group a SHIP Directory would have.
        if (Environment.GetEnvironmentVariable("SHIP_DEV_HOME") == "1")
        {
            portal.Factory.Services.GetRequiredService<Ship.Portal.Settings.ShipModeStore>().Save(new Ship.Portal.Settings.ModeChoice(Ship.Portal.Settings.ShipMode.Home));
            portal.Directory.AddOu("OU=People," + FakeDirectory.DomainDn);
            portal.Directory.AddGroup(961, "HomePort Users");
        }

        await cleanup!.RunAsync(Ship.Channel.AdminCleanupTrigger.Schedule, TestContext.Current.CancellationToken);
        // Passkeys are kept by objectGUID.
        portal.Directory.Replace(FakeDirectory.Jordan with { ObjectGuid = Guid.NewGuid() });
        await Task.Delay(Timeout.Infinite, TestContext.Current.CancellationToken);
    }

    private static void AddFamilySamples(FakeDirectory directory, DateTimeOffset now)
    {
        directory.RegisterCreatedUsers = true;
        directory.AddOu(FakeDirectory.KidsOu);
        directory.AddGroup(960, "Kids");
        var emma = directory.AddKid(1, "Emma Langley", "emma.langley", FakeDirectory.JordanAsTarget.DistinguishedName).Id;
        var leo = directory.AddKid(2, "Leo Langley", "leo.langley", FakeDirectory.JordanAsTarget.DistinguishedName).Id;
        directory.AddKid(3, "Mia Example", "mia.example", FakeDirectory.Ann.DistinguishedName);
        directory.Object(emma).Values["lastLogonTimestamp"] = [now.AddHours(-20).UtcDateTime.ToFileTimeUtc().ToString(System.Globalization.CultureInfo.InvariantCulture)];
        directory.Object(leo).Values["lastLogonTimestamp"] = [now.AddDays(-3).UtcDateTime.ToFileTimeUtc().ToString(System.Globalization.CultureInfo.InvariantCulture)];
    }

    private static void AddStaleSamples(FakeDirectory directory, DateTimeOffset now)
    {
        var people = "OU=Staff,DC=example,DC=test";
        var computers = "OU=Computers,DC=example,DC=test";
        directory.AddStale(1, "Old Contractor", "old.contractor", now.AddDays(-700), now.AddDays(-182), people).Values["description"] = ["Contractor, 2025 project"];
        directory.AddStale(2, "Summer Intern", "summer.intern", now.AddDays(-160), container: people);
        directory.AddStale(3, "Expired Vendor", "expired.vendor", now.AddDays(-400), now.AddDays(-20), people).Values["accountExpires"] =
            [now.AddDays(-12).UtcDateTime.ToFileTimeUtc().ToString(System.Globalization.CultureInfo.InvariantCulture)];
        directory.AddStale(4, "Left In March", "left.march", now.AddDays(-900), now.AddDays(-270), people, userAccountControl: 0x202);
        directory.AddStale(5, "OLD-LAPTOP", "old-laptop", now.AddDays(-1200), now.AddDays(-210), computers, computer: true);
        directory.AddStale(6, "LAB-PC-07", "lab-pc-07", now.AddDays(-500), now.AddDays(-96), computers, computer: true);
        var exempt = directory.AddStale(7, "Backup Agent", "svc.backupagent", now.AddDays(-900), now.AddDays(-300), people);
        directory.AddGroup(7101, "Never clean up", exempt.DistinguishedName);
    }

    private static void AddSignInSamples(FakeDirectory directory, DateTimeOffset now)
    {
        var down = new Ship.Broker.Core.AdminLockout.DomainController("dc3.example.test", IsPdc: false, IsLocal: false);
        directory.DomainControllers.Add(down);
        directory.FailingDcs.Add(down.Name);
        var bob = FakeDirectory.LockedBob.Summary;
        directory.SetSignIn(FakeDirectory.Pdc, bob.Id, lastLogon: now.AddDays(-2), badPwdCount: 5, badPasswordTime: now.AddMinutes(-3), lockoutTime: now.AddMinutes(-3),
            lastLogonTimestamp: now.AddDays(-9));
        directory.SetSignIn(FakeDirectory.OtherDc, bob.Id, lastLogon: now.AddHours(-20), badPwdCount: 2, badPasswordTime: now.AddMinutes(-41), lastLogonTimestamp: now.AddDays(-9));
        var ann = FakeDirectory.Ann.Summary;
        directory.SetSignIn(FakeDirectory.Pdc, ann.Id, lastLogon: now.AddDays(-6), badPwdCount: 0, lastLogonTimestamp: now.AddDays(-11));
        directory.SetSignIn(FakeDirectory.OtherDc, ann.Id, lastLogon: now.AddMinutes(-35), badPwdCount: 0, lastLogonTimestamp: now.AddDays(-11));

        void Add(Ship.Broker.Core.AdminLockout.DomainController dc, int id, double minutesAgo, params (string Name, string Value)[] data) =>
            directory.AddSecurityEvent(dc, id, now.AddMinutes(-minutesAgo), [("TargetUserName", bob.SamAccountName), ("TargetSid", bob.Sid), .. data]);

        Add(FakeDirectory.Pdc, 4740, 3, ("TargetDomainName", "PHONE-BOB"));
        Add(FakeDirectory.Pdc, 4740, 95, ("TargetDomainName", "PHONE-BOB"));
        foreach (var minutes in new[] { 3.2, 3.5, 4, 5, 7, 95.1, 95.4, 96, 97, 99 })
        {
            Add(FakeDirectory.Pdc, 4776, minutes, ("Workstation", "PHONE-BOB"), ("Status", "0xC000006A"));
        }

        Add(FakeDirectory.Pdc, 4776, 1, ("Workstation", "PHONE-BOB"), ("Status", "0xC0000234"));
        foreach (var hours in new[] { 1, 5, 9, 13, 17, 21 })
        {
            Add(FakeDirectory.Pdc, 4625, hours * 60, ("TargetUserSid", "S-1-0-0"), ("WorkstationName", "APP01"), ("IpAddress", "192.168.10.20"),
                ("Status", "0xC000006D"), ("SubStatus", "0xC000006A"), ("LogonType", "4"));
        }

        Add(FakeDirectory.Pdc, 4771, 41, ("IpAddress", "::ffff:192.168.20.57"), ("Status", "0x18"));
        Add(FakeDirectory.Pdc, 4771, 43, ("IpAddress", "::ffff:192.168.20.57"), ("Status", "0x18"));
    }

    /// <summary>
    /// Not a test: serves a portal whose broker was just paired, with no policy.json yet, on http://127.0.0.1:5400 (or
    /// $SHIP_DEV_PORT), to click through the setup wizard (/setup, then /setup/wizard). Sign in as jordan.langley (a domain
    /// administrator, in Domain Admins) with <see cref="FakeDirectory.Password"/>; ann.example isn't one. Saved settings stay in
    /// memory; mail "sends" to %TEMP%\ship-dev-mail.txt, and Import from PWM takes tests/Ship.Tests/Broker/PwmConfiguration.sample.xml.
    /// The portal trusts an explicit (unused) proxy, so Admin access shows the address SHIP sees. Run it with
    /// <c>dotnet test --project tests/Ship.Tests -- --filter-method "*setup_wizard_for_manual_testing*" --xunit-info --explicit only</c>.
    /// </summary>
    [Fact(Explicit = true)]
    public async Task Serve_a_freshly_paired_portal_for_the_setup_wizard_for_manual_testing()
    {
        var port = int.TryParse(Environment.GetEnvironmentVariable("SHIP_DEV_PORT"), out var configured) ? configured : 5400;
        var factory = new PortalFactory(
            ("Ship:Hosting:HttpPort", port.ToString(System.Globalization.CultureInfo.InvariantCulture)),
            ("Ship:Broker:ChannelPort", (port + 1).ToString(System.Globalization.CultureInfo.InvariantCulture)),
            ("Ship:Hosting:ListenAddress", "127.0.0.1"),
            ("Ship:Hosting:TrustedProxyNetworks:0", "10.99.99.1/32"));
        factory.UseKestrel();
        await using var portal = await PortalWithBroker.StartAsync(
            policyFile: new Ship.Broker.Core.Settings.InMemoryPolicyFile(),
            brokerServices: services =>
            {
                services.AddSingleton<IBrokerMailer>(new FileMailer());
                services.AddMailPasswordStore(new FakeMailPasswordStore());
                services.AddSingleton<Ship.Broker.Core.Authenticator.IAuthenticatorStore>(new FakeAuthenticatorFiles());
            },
            factory: factory);
        portal.Directory.GroupMembers["Domain Admins"] = [FakeDirectory.Jordan.Sid];
        // Paired, as after the install command: /setup moves on to signing in.
        portal.Factory.Services.GetRequiredService<Ship.Portal.Broker.BrokerTrustStore>().Trust(new string('a', 64), DateTimeOffset.UtcNow);
        await Task.Delay(Timeout.Infinite, TestContext.Current.CancellationToken);
    }

    /// <summary>
    /// Not a test: serves the portal in direct LDAP mode against an in-memory directory server on http://127.0.0.1:5400 (or
    /// $SHIP_DEV_PORT). $SHIP_DEV_LDAP_FLAVOR picks ActiveDirectory (the default), Samba or OpenLdap. Sign in as jordan.langley
    /// (an admin; the console may change accounts in OU=Staff) or jane.doe with <see cref="LdapBroker.Password"/>. With
    /// $SHIP_DEV_LDAP_SETUP=1 it starts unconfigured instead, so /setup can be clicked through: the setup code is in the
    /// test output, and any server name connects to the same fake directory. Run it with
    /// <c>dotnet test --project tests/Ship.Tests -- --filter-method "*direct_LDAP_mode_for_manual_testing*" --xunit-info --explicit only</c>.
    /// </summary>
    [Fact(Explicit = true)]
    public async Task Serve_the_portal_in_direct_LDAP_mode_for_manual_testing()
    {
        var flavor = Enum.TryParse<DirectoryFlavor>(Environment.GetEnvironmentVariable("SHIP_DEV_LDAP_FLAVOR"), ignoreCase: true, out var chosen) ? chosen : DirectoryFlavor.ActiveDirectory;
        var server = LdapBroker.Sample(flavor);
        var port = int.TryParse(Environment.GetEnvironmentVariable("SHIP_DEV_PORT"), out var configured) ? configured : 5400;
        using var secrets = new TempDirectory();
        var passwordFile = Path.Combine(secrets.Path, "ship_ldap_bind_password");
        await File.WriteAllTextAsync(passwordFile, FakeLdapServer.ServicePassword, TestContext.Current.CancellationToken);
        (string, string)[] settings =
        [
            ("Ship:Hosting:HttpPort", port.ToString(System.Globalization.CultureInfo.InvariantCulture)),
            ("Ship:Broker:ChannelPort", (port + 1).ToString(System.Globalization.CultureInfo.InvariantCulture)),
            ("Ship:Hosting:ListenAddress", "127.0.0.1"),
        ];
        if (Environment.GetEnvironmentVariable("SHIP_DEV_LDAP_SETUP") != "1")
        {
            settings =
            [
                .. settings,
                ("Ship:Ldap:Flavor", flavor.ToString()),
                ("Ship:Ldap:Server", "dc1.example.test"),
                ("Ship:Ldap:BaseDn", FakeLdapServer.BaseDn),
                ("Ship:Ldap:BindDn", server.ServiceDn),
            ];
        }

        var factory = new PortalFactory(settings)
        {
            TestServices = services =>
            {
                var original = (DirectLdapOptions)services.Last(service => service.ServiceType == typeof(DirectLdapOptions)).ImplementationInstance!;
                File.WriteAllText(Path.Combine(original.DataPath, BrokerPolicy.FileName), $$"""
                    {
                      "Admin": { "Group": "{{LdapBroker.AdminGroup}}" },
                      "DirectLdap": { "AdminOus": [ "{{LdapBroker.Staff}}" ] },
                      "Profile": { "EditableAttributes": [ "mobile" ], "BrokerWritableAttributes": [ "mobile", "jpegPhoto", "thumbnailPhoto" ] },
                      "People": { "Enabled": true }
                    }
                    """);
                services.AddSingleton(original with { PasswordFile = new BindPasswordFile(passwordFile), Connector = (_, _) => server });
            },
        };
        factory.UseKestrel();
        await using (factory)
        {
            factory.StartServer();
            await Task.Delay(Timeout.Infinite, TestContext.Current.CancellationToken);
        }
    }

    private sealed class FileMailer : IBrokerMailer
    {
        private static readonly string Path = System.IO.Path.Combine(System.IO.Path.GetTempPath(), "ship-dev-mail.txt");

        public bool IsConfigured => true;

        public Task SendAsync(BrokerMail mail, CancellationToken cancellationToken) =>
            File.AppendAllTextAsync(Path, $"--- {DateTime.Now:T} to {mail.To}: {mail.Subject}\n{mail.TextBody}\n", cancellationToken);
    }
}
