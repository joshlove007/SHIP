using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Testing;
using Microsoft.Extensions.Time.Testing;
using Ship.Broker.Core.Authenticator;
using Ship.Channel;
using Ship.Tests.Broker;
using Ship.WebAuthn;

namespace Ship.Tests.Passkeys;

/// <summary>A passkey standing in for the authenticator code at sign-in, after the password.</summary>
public sealed class PasskeySignInTests : IDisposable
{
    private const string Origin = "https://id.example.com";
    private const string PortalSession = TestBroker.PortalSession;

    private static readonly Guid JordanId = Guid.NewGuid();

    private readonly FakeTimeProvider _time = TestBroker.Clock();
    private readonly FakeDirectory _directory = new();
    private readonly InMemoryPasskeyStore _store = new();
    private readonly FakeAuthenticatorFiles _files = new();
    private readonly FixedAuthenticatorKey _key = new(8);
    private readonly FakeLogCollector _logs = new();
    private readonly Dictionary<string, string?> _policy = new()
    {
        ["Admin:Group"] = FakeDirectory.AdminGroup,
        ["Authenticator:Enabled"] = "true",
        ["Passkeys:Enabled"] = "true",
        ["Passkeys:SiteAddress"] = Origin,
    };
    private readonly List<SoftwareCredential> _credentials = [];
    private IBrokerRequestHandler? _broker;

    public PasskeySignInTests() => _directory.Replace(FakeDirectory.Jordan with { ObjectGuid = JordanId });

    private IBrokerRequestHandler Broker => _broker ??= TestBroker.Create(_directory, _time, policy: _policy, logs: _logs, services: services =>
    {
        services.AddSingleton<IPasskeyStore>(_store);
        services.AddSingleton<IAuthenticatorStore>(_files);
        services.AddSingleton<IAuthenticatorKey>(_key);
    });

    public void Dispose()
    {
        foreach (var credential in _credentials)
        {
            credential.Dispose();
        }
    }

    private Task<BrokerResponse> SendAsync(string operation, object payload) => Broker.SendAsync(_time, operation, payload);

    private async Task<SignInResult> PasswordAsync()
    {
        var response = await SendAsync(BrokerOperations.SignInWithPassword, new PasswordSignInRequest("jordan.langley", FakeDirectory.Password, PortalSession));
        Assert.True(response.Success, response.ErrorMessage);
        return response.PayloadAs<SignInResult>()!;
    }

    private string Code(byte[] secret) => Totp.Compute(secret, Totp.StepAt(_time.GetUtcNow()));

    /// <summary>An authenticator app set up in My profile from a password-only session (the account had nothing yet).</summary>
    private async Task<byte[]> SetUpAppAsync(SessionRequest session)
    {
        var setup = (await SendAsync(AuthenticatorOperations.BeginSetup, session)).PayloadAs<AuthenticatorSetup>()!;
        var secret = Base32.Decode(setup.Secret)!;
        Assert.True((await SendAsync(AuthenticatorOperations.ConfirmSetup, new AuthenticatorConfirmRequest(session, Code(secret)))).Success);
        _time.Advance(TimeSpan.FromSeconds(Totp.PeriodSeconds));
        return secret;
    }

    /// <summary>Signs in with the password and the code: a session that proved a second factor.</summary>
    private async Task<SessionRequest> SignInWithCodeAsync(byte[] secret)
    {
        var challenge = (await PasswordAsync()).SecondFactor!.Token;
        var done = await SendAsync(AuthenticatorOperations.SignInVerify, new AuthenticatorSignInRequest(challenge, PortalSession, Code(secret)));
        Assert.True(done.Success, done.ErrorMessage);
        _time.Advance(TimeSpan.FromSeconds(Totp.PeriodSeconds));
        return new SessionRequest(done.PayloadAs<SignInResult>()!.Ticket, PortalSession);
    }

    private async Task<SoftwareCredential> AddPasskeyAsync(SessionRequest session)
    {
        var begun = await SendAsync(PasskeyOperations.BeginAdd, session);
        Assert.True(begun.Success, begun.ErrorMessage);
        var answer = SoftwareAuthenticator.Register(begun.PayloadAs<PasskeySetup>()!.OptionsJson, Origin, out var credential, backupEligible: true);
        _credentials.Add(credential);
        var added = await SendAsync(PasskeyOperations.CompleteAdd, new PasskeyAddRequest(session, "Phone", answer));
        Assert.True(added.Success, added.ErrorMessage);
        return credential;
    }

    /// <summary>An account with an app, and a passkey added after signing in with its code.</summary>
    private async Task<(byte[] Secret, SoftwareCredential Passkey)> EnrolledAsync()
    {
        var secret = await SetUpAppAsync(await Broker.SignInAsync(_time));
        return (secret, await AddPasskeyAsync(await SignInWithCodeAsync(secret)));
    }

    private async Task<string> OptionsAsync(string challenge)
    {
        var begun = await SendAsync(PasskeyOperations.SignInBegin, new AuthenticatorChallengeRequest(challenge, PortalSession));
        Assert.True(begun.Success, begun.ErrorMessage);
        return begun.PayloadAs<PasskeySetup>()!.OptionsJson;
    }

    private Task<BrokerResponse> VerifyAsync(string challenge, string answer) =>
        SendAsync(PasskeyOperations.SignInVerify, new PasskeySignInRequest(challenge, PortalSession, answer));

    [Fact]
    public async Task After_the_password_a_passkey_finishes_the_sign_in_with_pwd_swk_mfa()
    {
        var (_, passkey) = await EnrolledAsync();

        var waiting = (await PasswordAsync()).SecondFactor!;
        Assert.True(waiting.PasskeyAllowed);
        var done = await VerifyAsync(waiting.Token, passkey.Assert(await OptionsAsync(waiting.Token), Origin));

        Assert.True(done.Success, done.ErrorMessage);
        var signIn = done.PayloadAs<SignInResult>()!;
        Assert.NotEmpty(signIn.Ticket);
        Assert.Equal(["pwd", "swk", "mfa"], signIn.Amr);
        Assert.NotNull(signIn.MfaAt);
        Assert.False(signIn.AuthenticatorConfirmed);
        Assert.Contains(_logs.GetSnapshot(), record => record.Id.Id == 7806);
        Assert.NotNull(Assert.Single(await _store.ReadAsync(JordanId, CancellationToken.None)).LastUsedAt);

        // Used up: the same answer, or another, doesn't finish anything again.
        Assert.Equal(AuthenticatorErrorCodes.ChallengeExpired, (await VerifyAsync(waiting.Token, passkey.Assert(await OptionsAsyncOrEmpty(waiting.Token), Origin))).ErrorCode);
    }

    private async Task<string> OptionsAsyncOrEmpty(string challenge)
    {
        var begun = await SendAsync(PasskeyOperations.SignInBegin, new AuthenticatorChallengeRequest(challenge, PortalSession));
        return begun.PayloadAs<PasskeySetup>()?.OptionsJson ?? """{"challenge":"AAAA"}""";
    }

    [Fact]
    public async Task A_passkey_added_with_only_a_password_never_counts_at_sign_in()
    {
        // The account's first factor: a passkey added with just the password. Then an app.
        var session = await Broker.SignInAsync(_time);
        var bootstrap = await AddPasskeyAsync(session);
        var secret = await SetUpAppAsync(await Broker.SignInAsync(_time));
        Assert.False(Assert.Single(await _store.ReadAsync(JordanId, CancellationToken.None)).AddedWithSecondFactor);

        var waiting = (await PasswordAsync()).SecondFactor!;
        var begun = await SendAsync(PasskeyOperations.SignInBegin, new AuthenticatorChallengeRequest(waiting.Token, PortalSession));

        Assert.False(waiting.PasskeyAllowed);
        Assert.Equal(PasskeyErrorCodes.NotAccepted, begun.ErrorCode);
        Assert.False(Assert.Single((await SendAsync(PasskeyOperations.Mine, await SignInWithCodeAsync(secret))).PayloadAs<PasskeyStatus>()!.Items).CountsAtSignIn);
        _ = bootstrap;
    }

    [Theory]
    [InlineData("no user verification")]
    [InlineData("another person's handle")]
    [InlineData("wrong origin")]
    [InlineData("old challenge")]
    public async Task An_answer_that_doesnt_check_out_counts_as_a_wrong_try(string wrong)
    {
        var (_, passkey) = await EnrolledAsync();
        var waiting = (await PasswordAsync()).SecondFactor!;
        var options = await OptionsAsync(waiting.Token);
        var answer = wrong switch
        {
            "no user verification" => passkey.Assert(options, Origin, userVerified: false),
            "another person's handle" => passkey.Assert(options, Origin, userHandleOverride: Guid.NewGuid().ToByteArray()),
            "wrong origin" => passkey.Assert(options, "https://id.example.net"),
            _ => passkey.Assert(options, Origin, challenge: "c29tZXRoaW5nIGVsc2U"),
        };

        var refused = await VerifyAsync(waiting.Token, answer);

        Assert.Equal(PasskeyErrorCodes.NotAccepted, refused.ErrorCode);
        Assert.Contains(_logs.GetSnapshot(), record => record.Id.Id == 7807);

        // Each request is checked once: the right answer needs a new one.
        Assert.Equal(PasskeyErrorCodes.NotAccepted, (await VerifyAsync(waiting.Token, passkey.Assert(options, Origin))).ErrorCode);
        Assert.True((await VerifyAsync(waiting.Token, passkey.Assert(await OptionsAsync(waiting.Token), Origin))).Success);
    }

    [Fact]
    public async Task Wrong_passkeys_and_wrong_codes_share_the_sign_in_budget()
    {
        var (secret, passkey) = await EnrolledAsync();
        var waiting = (await PasswordAsync()).SecondFactor!;

        for (var i = 0; i < 4; i++)
        {
            Assert.Equal(PasskeyErrorCodes.NotAccepted, (await VerifyAsync(waiting.Token, passkey.Assert(await OptionsAsync(waiting.Token), Origin, userVerified: false))).ErrorCode);
        }

        // The fifth wrong try, a code this time, pauses second steps for the account and ends this sign-in.
        Assert.Equal(AuthenticatorErrorCodes.ChallengeExpired,
            (await SendAsync(AuthenticatorOperations.SignInVerify, new AuthenticatorSignInRequest(waiting.Token, PortalSession, "000000"))).ErrorCode);

        var next = (await PasswordAsync()).SecondFactor!;
        Assert.Equal(PasskeyErrorCodes.NotAccepted, (await VerifyAsync(next.Token, passkey.Assert(await OptionsAsync(next.Token), Origin))).ErrorCode);
        Assert.Equal(AuthenticatorErrorCodes.InvalidCode,
            (await SendAsync(AuthenticatorOperations.SignInVerify, new AuthenticatorSignInRequest(next.Token, PortalSession, Code(secret)))).ErrorCode);
    }

    [Fact]
    public async Task A_counter_that_goes_backwards_is_refused()
    {
        var (_, passkey) = await EnrolledAsync();
        passkey.Counter = 5;
        var first = (await PasswordAsync()).SecondFactor!;
        Assert.True((await VerifyAsync(first.Token, passkey.Assert(await OptionsAsync(first.Token), Origin))).Success);

        passkey.Counter = 3;
        var second = (await PasswordAsync()).SecondFactor!;
        Assert.Equal(PasskeyErrorCodes.NotAccepted, (await VerifyAsync(second.Token, passkey.Assert(await OptionsAsync(second.Token), Origin))).ErrorCode);
    }

    [Fact]
    public async Task Removing_a_passkey_that_counts_at_sign_in_needs_a_session_that_proved_a_second_factor()
    {
        _policy["Authenticator:SignIn"] = "Off";
        var counts = PasskeyResetTests.Example("Phone", _time.GetUtcNow()) with { AddedWithSecondFactor = true };
        var bootstrap = PasskeyResetTests.Example("Laptop", _time.GetUtcNow());
        await _store.WriteAsync(JordanId, [counts, bootstrap], CancellationToken.None);
        var passwordOnly = await Broker.SignInAsync(_time);

        var refused = await SendAsync(PasskeyOperations.Remove, new PasskeyRemoveRequest(passwordOnly, counts.Id));
        var removed = await SendAsync(PasskeyOperations.Remove, new PasskeyRemoveRequest(passwordOnly, bootstrap.Id));

        Assert.Equal(PasskeyErrorCodes.SecondFactorRequired, refused.ErrorCode);
        Assert.True(removed.Success, removed.ErrorMessage);
        Assert.Equal(counts.Id, Assert.Single(await _store.ReadAsync(JordanId, CancellationToken.None)).Id);
    }

    [Fact]
    public async Task With_passkeys_off_the_sign_in_doesnt_offer_one()
    {
        var (_, passkey) = await EnrolledAsync();
        _ = passkey;
        _policy["Passkeys:Enabled"] = "false";
        _broker = null;

        var waiting = (await PasswordAsync()).SecondFactor!;

        Assert.False(waiting.PasskeyAllowed);
        Assert.Equal(PasskeyErrorCodes.NotAccepted,
            (await SendAsync(PasskeyOperations.SignInBegin, new AuthenticatorChallengeRequest(waiting.Token, PortalSession))).ErrorCode);
    }
}
