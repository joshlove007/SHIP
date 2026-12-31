using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Logging.Testing;
using Microsoft.Extensions.Time.Testing;
using Ship.Broker.Core;
using Ship.Broker.Core.Authenticator;
using Ship.Broker.Core.Entra;
using Ship.Broker.Core.Sessions;
using Ship.Channel;

namespace Ship.Tests.Broker;

public class EntraSignInTests
{
    private const string PortalSession = TestBroker.PortalSession;

    private readonly FakeTimeProvider _time = TestBroker.Clock();
    private readonly FakeDirectory _directory = new();
    private readonly FakeEntra _entra = new();
    private readonly FakeLogCollector _logs = new();
    private readonly Dictionary<string, string?> _policy = FakeEntra.Policy();
    private readonly FakeAuthenticatorFiles _authenticators = new();
    private readonly FixedAuthenticatorKey _authenticatorKey = new(3);
    private IBrokerRequestHandler? _broker;
    private SessionTicketService? _tickets;

    private IBrokerRequestHandler Broker => _broker ??= TestBroker.Create(
        _directory, _time, policy: _policy, logs: _logs, built: provider => _tickets = provider.GetRequiredService<SessionTicketService>(),
        services: services =>
        {
            services.AddSingleton<IEntraMetadata>(new EntraMetadata(_entra, _time, NullLogger<EntraMetadata>.Instance));
            services.AddSingleton<IAuthenticatorStore>(_authenticators);
            services.AddSingleton<IAuthenticatorKey>(_authenticatorKey);
        });

    private Dictionary<string, object> Claims() => FakeEntra.Claims(_time.GetUtcNow());

    private Task<BrokerResponse> SignInAsync(string idToken, string? nonce = null) =>
        Broker.SendAsync(_time, EntraOperations.SignIn, new EntraSignInRequest(idToken, nonce ?? EntraSignIn.NonceFor(PortalSession), PortalSession));

    private Task<BrokerResponse> SignInAsync(Dictionary<string, object> claims) => SignInAsync(_entra.IdToken(claims));

    private static SessionRequest Session(BrokerResponse response) => new(response.PayloadAs<SignInResult>()!.Ticket, PortalSession);

    /// <summary>Name matching only works with AllowedGroups; Jordan is in the allowed group.</summary>
    private void AllowNameMatching(EntraAccountMatching matching)
    {
        _policy["EntraSignIn:AccountMatching"] = matching.ToString();
        _policy["EntraSignIn:AllowedGroups:0"] = "Entra Users";
        _directory.GroupMembers["Entra Users"] = [FakeDirectory.Jordan.Sid];
    }

    private Dictionary<string, object> WithAuthTime()
    {
        var claims = Claims();
        claims["auth_time"] = _time.GetUtcNow().ToUnixTimeSeconds();
        return claims;
    }

    private Dictionary<string, object> ClaimsWithoutSid()
    {
        var claims = Claims();
        claims.Remove("onprem_sid");
        return claims;
    }

    [Fact]
    public async Task A_valid_token_signs_in_the_synced_account_with_the_tokens_sign_in_time()
    {
        _policy["Admin:Group"] = FakeDirectory.AdminGroup;
        var claims = Claims();
        claims["auth_time"] = _time.GetUtcNow().AddMinutes(-5).ToUnixTimeSeconds();

        var response = await SignInAsync(claims);

        Assert.True(response.Success, response.ErrorMessage);
        Assert.Equal(FakeDirectory.Jordan.Sid, response.PayloadAs<SignInResult>()!.Account.Sid);
        var profile = await Broker.SendAsync(_time, BrokerOperations.GetMyProfile, Session(response));
        Assert.True(profile.Success);
        // The admin console's recent sign-in rule runs from auth_time, not from when the ticket was issued.
        var capabilities = (await Broker.SendAsync(_time, AdminOperations.Capabilities, Session(response))).PayloadAs<AdminCapabilities>()!;
        // Counted from auth_time: ordinary changes follow the switch (8 hours), never from when the ticket was issued.
        Assert.Equal(_time.GetUtcNow().AddMinutes(-5) + TimeSpan.FromHours(8), capabilities.RecentSignInUntil);
        Assert.Contains(_logs.GetSnapshot(), record => record.Id.Id == 1101 && record.Message.Contains("jordan.langley", StringComparison.Ordinal));
    }

    [Theory]
    [InlineData("audience")]
    [InlineData("issuer")]
    [InlineData("tenant")]
    [InlineData("expired")]
    [InlineData("not yet valid")]
    [InlineData("issued long ago")]
    [InlineData("nonce")]
    [InlineData("no nonce")]
    [InlineData("guest")]
    [InlineData("future auth_time")]
    public async Task Tokens_that_fail_a_check_are_refused(string problem)
    {
        var claims = Claims();
        var now = _time.GetUtcNow();
        switch (problem)
        {
            case "audience": claims["aud"] = "00000003-0000-0000-c000-000000000000"; break;
            case "issuer": claims["iss"] = "https://login.microsoftonline.com/99999999-2222-3333-4444-555555555555/v2.0"; break;
            case "tenant": claims["tid"] = "99999999-2222-3333-4444-555555555555"; break;
            case "expired": claims["exp"] = now.AddMinutes(-3).ToUnixTimeSeconds(); claims["iat"] = now.AddMinutes(-8).ToUnixTimeSeconds(); break;
            case "not yet valid": claims["nbf"] = now.AddMinutes(5).ToUnixTimeSeconds(); break;
            case "issued long ago": claims["iat"] = now.AddMinutes(-30).ToUnixTimeSeconds(); break;
            case "nonce": claims["nonce"] = EntraSignIn.NonceFor("another-portal-session-123"); break;
            case "no nonce": claims.Remove("nonce"); break;
            case "guest": claims["idp"] = "https://sts.windows.net/99999999-2222-3333-4444-555555555555/"; break;
            case "future auth_time": claims["auth_time"] = now.AddMinutes(10).ToUnixTimeSeconds(); break;
        }

        var response = await SignInAsync(claims);

        Assert.Equal(EntraErrorCodes.InvalidToken, response.ErrorCode);
        Assert.Contains(_logs.GetSnapshot(), record => record.Id.Id == 1103);
    }

    [Fact]
    public async Task A_small_clock_difference_is_tolerated()
    {
        var claims = Claims();
        claims["nbf"] = claims["iat"] = _time.GetUtcNow().AddMinutes(1).ToUnixTimeSeconds();

        Assert.True((await SignInAsync(claims)).Success);
    }

    [Fact]
    public async Task A_token_with_a_forged_signature_is_refused()
    {
        // Same key id as the published key, different key.
        var forged = _entra.IdToken(Claims(), FakeEntra.NewKey(_entra.SigningKey.KeyId!));

        Assert.Equal(EntraErrorCodes.InvalidToken, (await SignInAsync(forged)).ErrorCode);
    }

    [Fact]
    public async Task An_unsigned_token_is_refused()
    {
        var parts = _entra.IdToken(Claims()).Split('.');
        var unsigned = System.Buffers.Text.Base64Url.EncodeToString("{\"alg\":\"none\",\"typ\":\"JWT\"}"u8) + "." + parts[1] + ".";

        Assert.Equal(EntraErrorCodes.InvalidToken, (await SignInAsync(unsigned)).ErrorCode);
    }

    [Fact]
    public async Task The_nonce_must_belong_to_the_portal_session_the_ticket_is_for()
    {
        // A portal that passes the token's own nonce along with someone else's session still gets nowhere.
        var claims = Claims();
        claims["nonce"] = "attacker-chosen";

        var response = await SignInAsync(_entra.IdToken(claims), nonce: "attacker-chosen");

        Assert.Equal(EntraErrorCodes.InvalidToken, response.ErrorCode);
    }

    [Fact]
    public async Task A_token_signs_in_only_once()
    {
        var token = _entra.IdToken(Claims());

        Assert.True((await SignInAsync(token)).Success);
        Assert.Equal(EntraErrorCodes.InvalidToken, (await SignInAsync(token)).ErrorCode);
    }

    [Fact]
    public async Task A_token_signed_with_the_apps_own_key_signs_in()
    {
        // Entra lists an app's own signing key (SAML single sign-on, claims mapping) only with ?appid=.
        _entra.UseAppSigningKey("app-key-1");

        var response = await SignInAsync(Claims());

        Assert.True(response.Success, response.ErrorMessage);
    }

    [Fact]
    public async Task A_new_signing_key_is_fetched_once_and_then_cached()
    {
        Assert.True((await SignInAsync(Claims())).Success);
        Assert.Equal(1, _entra.MetadataFetches);

        _time.Advance(EntraMetadata.MinimumRefreshInterval);
        _entra.Rotate("key-2");
        Assert.True((await SignInAsync(Claims())).Success);
        Assert.Equal(2, _entra.MetadataFetches);

        // Made-up key ids can't make the broker hammer Microsoft: the next refresh waits a few minutes.
        var unknown = _entra.IdToken(Claims(), FakeEntra.NewKey("key-unknown"));
        Assert.Equal(EntraErrorCodes.InvalidToken, (await SignInAsync(unknown)).ErrorCode);
        Assert.Equal(2, _entra.MetadataFetches);
    }

    [Fact]
    public async Task When_Microsoft_cant_be_reached_the_sign_in_fails_with_its_own_error()
    {
        _entra.Unreachable = true;

        var response = await SignInAsync(Claims());

        Assert.Equal(EntraErrorCodes.KeysUnavailable, response.ErrorCode);
    }

    [Fact]
    public async Task Keys_already_fetched_keep_working_while_Microsoft_is_unreachable()
    {
        Assert.True((await SignInAsync(Claims())).Success);
        _entra.Unreachable = true;
        _time.Advance(EntraMetadata.CacheLifetime);

        Assert.True((await SignInAsync(Claims())).Success);
    }

    [Fact]
    public async Task The_onprem_sid_decides_the_account_whatever_name_the_token_carries()
    {
        var claims = Claims();
        claims["upn"] = claims["preferred_username"] = FakeDirectory.Expired.UserPrincipalName;

        var response = await SignInAsync(claims);

        Assert.Equal(FakeDirectory.Jordan.Sid, response.PayloadAs<SignInResult>()!.Account.Sid);
    }

    [Fact]
    public async Task Without_an_onprem_sid_the_default_matching_refuses()
    {
        var claims = Claims();
        claims.Remove("onprem_sid");

        var response = await SignInAsync(claims);

        Assert.Equal(EntraErrorCodes.NoAccount, response.ErrorCode);
        Assert.Contains(_logs.GetSnapshot(), record => record.Id.Id == 1102 && record.Message.Contains("token has no on-premises SID", StringComparison.Ordinal));
    }

    [Fact]
    public async Task User_principal_name_matching_uses_the_upn_and_never_the_sAMAccountName()
    {
        AllowNameMatching(EntraAccountMatching.UserPrincipalName);
        Assert.Equal(FakeDirectory.Jordan.Sid, (await SignInAsync(ClaimsWithoutSid())).PayloadAs<SignInResult>()!.Account.Sid);

        var claims = ClaimsWithoutSid();
        claims["upn"] = claims["preferred_username"] = FakeDirectory.Jordan.SamAccountName;
        Assert.Equal(EntraErrorCodes.NoAccount, (await SignInAsync(claims)).ErrorCode);
    }

    [Fact]
    public async Task Name_matching_never_uses_preferred_username()
    {
        AllowNameMatching(EntraAccountMatching.OnPremisesSidOrUserPrincipalName);
        var claims = ClaimsWithoutSid();
        claims.Remove("upn");

        Assert.Equal(EntraErrorCodes.NoAccount, (await SignInAsync(claims)).ErrorCode);
    }

    [Fact]
    public async Task Sid_or_upn_matching_falls_back_to_the_name_only_when_the_token_has_no_sid()
    {
        AllowNameMatching(EntraAccountMatching.OnPremisesSidOrUserPrincipalName);
        Assert.True((await SignInAsync(ClaimsWithoutSid())).Success);

        var claims = Claims();
        claims["onprem_sid"] = "S-1-5-21-100-200-300-9999";
        Assert.Equal(EntraErrorCodes.NoAccount, (await SignInAsync(claims)).ErrorCode);
    }

    [Theory]
    [InlineData("adminCount")]
    [InlineData("nested in Domain Admins")]
    [InlineData("groups unreadable")]
    [InlineData("SHIP admin")]
    [InlineData("Admin settings unusable")]
    public async Task Name_matching_never_reaches_an_account_that_can_administer_anything(string kind)
    {
        AllowNameMatching(EntraAccountMatching.OnPremisesSidOrUserPrincipalName);
        var ordinary = FakeDirectory.OrdinaryState;
        switch (kind)
        {
            case "adminCount": _directory.EntraStates[FakeDirectory.Jordan.Sid] = ordinary with { AdminCount = 1 }; break;
            case "nested in Domain Admins": _directory.EntraStates[FakeDirectory.Jordan.Sid] = ordinary with { GroupSids = [.. ordinary.GroupSids!, "S-1-5-21-100-200-300-512"] }; break;
            case "groups unreadable": _directory.EntraStates[FakeDirectory.Jordan.Sid] = ordinary with { GroupSids = null }; break;
            case "SHIP admin": _policy["Admin:Group"] = FakeDirectory.AdminGroup; break;
            // Out of range, so the Admin section is refused and nobody can be shown not to be an admin.
            case "Admin settings unusable": _policy["Admin:ProtectedActionMaxSignInAge"] = "7.00:00:00"; break;
        }

        var byName = await SignInAsync(ClaimsWithoutSid());
        var bySid = await SignInAsync(Claims());

        Assert.Equal(EntraErrorCodes.NoAccount, byName.ErrorCode);
        Assert.Contains(_logs.GetSnapshot(), record => record.Id.Id == 1102 && record.Message.Contains("matched by user principal name", StringComparison.Ordinal));
        // The synced SID is proof of the same person, so it still works.
        Assert.True(bySid.Success, bySid.ErrorMessage);
    }

    [Theory]
    [InlineData(EntraAccountMatching.UserPrincipalName)]
    [InlineData(EntraAccountMatching.OnPremisesSidOrUserPrincipalName)]
    public async Task Name_matching_without_allowed_groups_is_refused_as_a_setting(EntraAccountMatching matching)
    {
        _policy["EntraSignIn:AccountMatching"] = matching.ToString();
        var policy = new EntraSignInPolicy { Enabled = true, TenantId = FakeEntra.TenantId, ClientId = FakeEntra.ClientId, AccountMatching = matching };
        var errors = new List<System.ComponentModel.DataAnnotations.ValidationResult>();

        var valid = System.ComponentModel.DataAnnotations.Validator.TryValidateObject(policy, new(policy), errors, validateAllProperties: true);

        Assert.False(valid);
        Assert.Contains(nameof(EntraSignInPolicy.AllowedGroups), Assert.Single(errors).MemberNames);
        // Written into policy.json anyway, the section isn't used at all.
        var refused = await TestBroker.RefusedForBrokenRulesAsync(() => Broker.SendAsync(_time, EntraOperations.GetSettings, null));
        Assert.Contains("AllowedGroups", refused.Message, StringComparison.Ordinal);
        await TestBroker.RefusedForBrokenRulesAsync(() => SignInAsync(ClaimsWithoutSid()));
    }

    [Theory]
    [InlineData("expired", "account expired")]
    [InlineData("locked out", "account locked out")]
    [InlineData("unreadable", "couldn't be read")]
    public async Task Expired_locked_out_or_unreadable_accounts_cant_sign_in(string kind, string logged)
    {
        _directory.EntraStates[FakeDirectory.Jordan.Sid] = kind switch
        {
            "expired" => FakeDirectory.OrdinaryState with { AccountExpires = _time.GetUtcNow().AddDays(-1) },
            "locked out" => FakeDirectory.OrdinaryState with { LockedOut = true },
            _ => null,
        };

        var response = await SignInAsync(Claims());

        Assert.Equal(EntraErrorCodes.NoAccount, response.ErrorCode);
        Assert.Contains(_logs.GetSnapshot(), record => record.Id.Id == 1102 && record.Message.Contains(logged, StringComparison.Ordinal));
    }

    [Fact]
    public async Task An_account_that_expires_later_can_sign_in()
    {
        _directory.EntraStates[FakeDirectory.Jordan.Sid] = FakeDirectory.OrdinaryState with { AccountExpires = _time.GetUtcNow().AddDays(1) };

        Assert.True((await SignInAsync(Claims())).Success);
    }

    [Theory]
    [InlineData(true, false)]
    [InlineData(false, true)]
    public async Task An_expired_password_or_one_that_must_be_changed_sends_them_to_change_it(bool expired, bool mustChange)
    {
        _directory.EntraStates[FakeDirectory.Jordan.Sid] = FakeDirectory.OrdinaryState with { PasswordExpired = expired, MustChangePassword = mustChange };

        var response = await SignInAsync(Claims());

        Assert.Equal(BrokerErrorCodes.PasswordChangeRequired, response.ErrorCode);
        Assert.Null(response.Payload);
    }

    [Theory]
    [InlineData("S-1-5-21-100-200-300-1107")]
    [InlineData("S-1-5-21-100-200-300-500")]
    public async Task Disabled_and_built_in_accounts_cant_sign_in(string sid)
    {
        var claims = Claims();
        claims["onprem_sid"] = sid;

        Assert.Equal(EntraErrorCodes.NoAccount, (await SignInAsync(claims)).ErrorCode);
    }

    [Fact]
    public async Task Allowed_groups_limit_who_may_sign_in()
    {
        _policy["EntraSignIn:AllowedGroups:0"] = "Entra Users";
        Assert.Equal(EntraErrorCodes.NoAccount, (await SignInAsync(Claims())).ErrorCode);

        _directory.GroupMembers["Entra Users"] = [FakeDirectory.Jordan.Sid];
        Assert.True((await SignInAsync(Claims())).Success);
    }

    [Fact]
    public async Task Requiring_mfa_refuses_tokens_without_it()
    {
        _policy["EntraSignIn:RequireMfa"] = "true";
        Assert.Equal(EntraErrorCodes.MfaRequired, (await SignInAsync(Claims())).ErrorCode);

        // Without the optional amr claim, the log points at the app registration instead.
        var withoutAmr = Claims();
        withoutAmr.Remove("amr");
        Assert.Equal(EntraErrorCodes.MfaRequired, (await SignInAsync(withoutAmr)).ErrorCode);
        Assert.Contains(_logs.GetSnapshot(), record => record.Id.Id == 1102 && record.Message.Contains("no amr claim at all", StringComparison.Ordinal));

        var claims = Claims();
        claims["amr"] = new[] { "pwd", "mfa" };
        Assert.True((await SignInAsync(claims)).Success);
    }

    [Theory]
    [InlineData(-60)]
    [InlineData(null)]
    public async Task An_old_or_unknown_Entra_sign_in_cant_change_security_answers_even_with_a_fresh_ticket(int? authMinutesAgo)
    {
        // Single sign-on issues a fresh ticket for a sign-in Entra made long ago (a browser left open); only auth_time counts.
        _policy["SecurityQuestions:Enabled"] = "true";
        _policy["SecurityQuestions:QuestionsToSet"] = "1";
        _policy["SecurityQuestions:QuestionsToAsk"] = "1";
        _policy["SecurityQuestions:Questions:0"] = "What street did you grow up on?";
        var claims = Claims();
        if (authMinutesAgo is { } minutes)
        {
            claims["auth_time"] = _time.GetUtcNow().AddMinutes(minutes).ToUnixTimeSeconds();
        }
        else
        {
            claims.Remove("auth_time");
        }

        var session = Session(await SignInAsync(claims));
        var mine = (await Broker.SendAsync(_time, QuestionsOperations.Mine, session)).PayloadAs<SecurityQuestionsStatus>()!;
        var saved = await Broker.SendAsync(_time, QuestionsOperations.Save,
            new SecurityQuestionsSaveRequest(session, [new SecurityAnswer("What street did you grow up on?", "Elm Street")]));

        Assert.Null(mine.RecentSignInUntil);
        Assert.Equal(QuestionsErrorCodes.ReauthenticationRequired, saved.ErrorCode);
        Assert.Empty(_directory.ResponseWrites);
    }

    [Theory]
    [InlineData("true", true, false)]
    [InlineData("true", false, true)]
    [InlineData("false", true, true)]
    public async Task An_authenticator_code_is_asked_for_unless_microsoft_already_asked_for_a_second_factor_and_that_is_trusted(string trust, bool mfa, bool challenged)
    {
        _policy["Authenticator:Enabled"] = "true";
        _policy["Authenticator:TrustEntraMfa"] = trust;
        var jordan = FakeDirectory.Jordan.Sid;
        _authenticators.Files[jordan] = ShipOtpFormat.Write(
            new AuthenticatorRecord(Authenticators.NewSecret(), _time.GetUtcNow(), [], OtpFormat.Ship), jordan, _authenticatorKey.Value.Span);
        var claims = Claims();
        if (mfa)
        {
            claims["amr"] = new[] { "pwd", "mfa" };
        }

        var result = (await SignInAsync(claims)).PayloadAs<SignInResult>()!;

        Assert.Equal(challenged, result.SecondFactor is not null);
        Assert.Equal(challenged, result.Ticket.Length == 0);
        if (!challenged)
        {
            // Microsoft's MFA is the second factor the ticket records, proven when Entra says the user signed in.
            Assert.Equal(["pwd", "mfa"], result.Amr);
            Assert.Equal(_time.GetUtcNow().AddMinutes(-1), result.MfaAt);
        }
    }

    [Fact]
    public async Task Microsofts_mfa_isnt_recorded_as_a_second_factor_when_the_policy_doesnt_trust_it()
    {
        _policy["Authenticator:TrustEntraMfa"] = "false";
        var claims = Claims();
        claims["amr"] = new[] { "pwd", "mfa" };

        var result = (await SignInAsync(claims)).PayloadAs<SignInResult>()!;

        Assert.NotEmpty(result.Ticket);
        Assert.Equal(["pwd"], result.Amr);
        Assert.Null(result.MfaAt);
    }

    // Microsoft authenticated just now (as when SHIP asked it to) or earlier (single sign-on), then the code took three minutes.
    [Theory]
    [InlineData(0, true)]
    [InlineData(2, true)]
    [InlineData(3, false)]
    [InlineData(600, false)]
    public async Task A_code_after_Microsoft_moves_auth_time_only_when_Microsoft_had_just_authenticated(int minutesBefore, bool moves)
    {
        _policy["Authenticator:Enabled"] = "true";
        var jordan = FakeDirectory.Jordan.Sid;
        var secret = Authenticators.NewSecret();
        _authenticators.Files[jordan] = ShipOtpFormat.Write(
            new AuthenticatorRecord(secret, _time.GetUtcNow(), [], OtpFormat.Ship), jordan, _authenticatorKey.Value.Span);
        var proved = _time.GetUtcNow().AddMinutes(-minutesBefore);
        var claims = Claims();
        claims["auth_time"] = proved.ToUnixTimeSeconds();
        var challenge = (await SignInAsync(claims)).PayloadAs<SignInResult>()!.SecondFactor!.Token;
        _time.Advance(TimeSpan.FromMinutes(3));

        var finished = await Broker.SendAsync(_time, AuthenticatorOperations.SignInVerify,
            new AuthenticatorSignInRequest(challenge, PortalSession, Totp.Compute(secret, Totp.StepAt(_time.GetUtcNow()))));

        var ticket = _tickets!.Validate(finished.PayloadAs<SignInResult>()!.Ticket, PortalSession)!;
        Assert.Equal(moves ? _time.GetUtcNow() : proved, ticket.AuthTime);
        // SHIP's own recent sign-in rules still go by when Microsoft authenticated.
        Assert.Equal(proved, ticket.SignedInAt);
    }

    [Theory]
    [InlineData("0", 0x200, true)]
    [InlineData("0", 0x10200, false)]
    [InlineData("133500000000000000", 0x200, false)]
    [InlineData(null, 0x200, false)]
    public void Password_never_expires_wins_over_must_change_as_in_Windows(string? pwdLastSet, int userAccountControl, bool mustChange)
    {
        // Entra sign-in reads the account state through the same rule as password sign-in.
        Assert.Equal(mustChange, Ship.Broker.Core.DirectoryText.PasswordFlags.MustChange(pwdLastSet, userAccountControl));
    }

    [Fact]
    public async Task Without_auth_time_the_session_never_counts_as_a_recent_sign_in()
    {
        _policy["Admin:Group"] = FakeDirectory.AdminGroup;
        var claims = Claims();
        claims.Remove("auth_time");

        var response = await SignInAsync(claims);

        Assert.True(response.Success);
        var capabilities = (await Broker.SendAsync(_time, AdminOperations.Capabilities, Session(response))).PayloadAs<AdminCapabilities>()!;
        Assert.True(capabilities.IsAdmin);
        Assert.Null(capabilities.RecentSignInUntil);
        // Admins are told the app registration lacks the claim, until a token has it.
        Assert.True(capabilities.MicrosoftSignInTimeMissing);
        var later = await SignInAsync(WithAuthTime());
        var after = (await Broker.SendAsync(_time, AdminOperations.Capabilities, Session(later))).PayloadAs<AdminCapabilities>()!;
        Assert.False(after.MicrosoftSignInTimeMissing);
    }

    [Fact]
    public async Task Repeated_refusals_for_one_account_are_throttled()
    {
        _policy["EntraSignIn:RequireMfa"] = "true";
        for (var i = 0; i < Ship.Broker.Core.Passwords.SignInThrottle.MaxAttempts; i++)
        {
            Assert.Equal(EntraErrorCodes.MfaRequired, (await SignInAsync(Claims())).ErrorCode);
        }

        Assert.Equal(BrokerErrorCodes.Throttled, (await SignInAsync(Claims())).ErrorCode);
    }

    // A silent attempt is nobody guessing: Microsoft says who it is. Its refusals leave the budget password sign-ins share.
    [Fact]
    public async Task Refused_silent_attempts_dont_count_against_the_accounts_sign_in_budget()
    {
        _policy["EntraSignIn:RequireMfa"] = "true";
        Task<BrokerResponse> SilentlyAsync() => Broker.SendAsync(_time, EntraOperations.SignIn,
            new EntraSignInRequest(_entra.IdToken(Claims()), EntraSignIn.NonceFor(PortalSession), PortalSession, Silent: true));

        for (var i = 0; i <= Ship.Broker.Core.Passwords.SignInThrottle.MaxAttempts; i++)
        {
            Assert.Equal(EntraErrorCodes.MfaRequired, (await SilentlyAsync()).ErrorCode);
        }

        // Clicked ones still have the whole budget, and once it's used up a silent one is refused too.
        for (var i = 0; i < Ship.Broker.Core.Passwords.SignInThrottle.MaxAttempts; i++)
        {
            Assert.Equal(EntraErrorCodes.MfaRequired, (await SignInAsync(Claims())).ErrorCode);
        }

        Assert.Equal(BrokerErrorCodes.Throttled, (await SilentlyAsync()).ErrorCode);
    }

    [Theory]
    [InlineData("false", FakeEntra.TenantId)]
    [InlineData("true", "example.com")]
    public async Task Turned_off_or_misconfigured_it_is_not_offered_and_refuses_tokens(string enabled, string tenant)
    {
        _policy["EntraSignIn:Enabled"] = enabled;
        _policy["EntraSignIn:TenantId"] = tenant;

        if (enabled == "true")
        {
            // Turned on with a tenant that isn't a GUID, the section breaks its rules and isn't used at all.
            await TestBroker.RefusedForBrokenRulesAsync(() => Broker.SendAsync(_time, EntraOperations.GetSettings, null));
            await TestBroker.RefusedForBrokenRulesAsync(() => SignInAsync(Claims()));
        }
        else
        {
            var settings = (await Broker.SendAsync(_time, EntraOperations.GetSettings, null)).PayloadAs<EntraSignInSettings>()!;
            Assert.False(settings.Enabled);
            Assert.Null(settings.ClientId);
            Assert.Equal(EntraErrorCodes.Disabled, (await SignInAsync(Claims())).ErrorCode);
        }

        Assert.Equal(0, _entra.MetadataFetches);
    }

    [Fact]
    public async Task The_settings_tell_the_portal_which_app_and_tenant_to_use()
    {
        _policy["EntraSignIn:ClientId"] = FakeEntra.ClientId.ToUpperInvariant();

        var settings = (await Broker.SendAsync(_time, EntraOperations.GetSettings, null)).PayloadAs<EntraSignInSettings>()!;

        Assert.Equal(new EntraSignInSettings(true, FakeEntra.TenantId, FakeEntra.ClientId), settings);
    }

    [Fact]
    public async Task The_token_never_reaches_the_log()
    {
        var token = _entra.IdToken(Claims());
        await SignInAsync(token);
        await SignInAsync(token);

        Assert.DoesNotContain(_logs.GetSnapshot(), record => record.Message.Contains(token.Split('.')[2], StringComparison.Ordinal));
    }
}
