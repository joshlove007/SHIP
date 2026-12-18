using Microsoft.Extensions.Time.Testing;
using Ship.Broker.Core;
using Ship.Broker.Core.OneTimeCodes;

namespace Ship.Tests.Broker;

public class OneTimeCodeTests
{
    private const string Purpose = "test";
    private const string Sid = "S-1-5-21-1-2-3-1105";

    private readonly FakeTimeProvider _time = new(new DateTimeOffset(2026, 12, 17, 12, 0, 0, TimeSpan.Zero));
    private readonly OneTimeCodeService _codes;

    public OneTimeCodeTests() => _codes = new OneTimeCodeService(_time);

    [Fact]
    public void A_code_has_eight_digits_and_works_exactly_once()
    {
        var issued = _codes.Issue(Purpose, Sid)!;

        Assert.Matches("^[0-9]{8}$", issued.Code);
        Assert.Equal(_time.GetUtcNow() + OneTimeCodeService.Lifetime, issued.ExpiresAt);
        Assert.Equal(CodeCheckOutcome.Accepted, _codes.Verify(Purpose, Sid, issued.Code));
        Assert.Equal(CodeCheckOutcome.Rejected, _codes.Verify(Purpose, Sid, issued.Code));
    }

    [Fact]
    public void A_code_expires_after_its_lifetime()
    {
        var issued = _codes.Issue(Purpose, Sid)!;

        _time.Advance(OneTimeCodeService.Lifetime);

        Assert.Equal(CodeCheckOutcome.Rejected, _codes.Verify(Purpose, Sid, issued.Code));
    }

    [Fact]
    public void Too_many_wrong_guesses_burn_the_code()
    {
        var issued = _codes.Issue(Purpose, Sid)!;
        var wrong = issued.Code == "00000000" ? "11111111" : "00000000";

        for (var i = 0; i < OneTimeCodeService.MaxTries - 1; i++)
        {
            Assert.Equal(CodeCheckOutcome.Rejected, _codes.Verify(Purpose, Sid, wrong));
        }

        Assert.Equal(CodeCheckOutcome.Rejected, _codes.Verify(Purpose, Sid, "not a code"));
        Assert.Equal(CodeCheckOutcome.Rejected, _codes.Verify(Purpose, Sid, issued.Code));
    }

    [Fact]
    public void A_new_code_waits_for_the_cooldown_and_then_replaces_the_old_one()
    {
        var first = _codes.Issue(Purpose, Sid)!;

        _time.Advance(OneTimeCodeService.ResendCooldown - TimeSpan.FromSeconds(1));
        Assert.Null(_codes.Issue(Purpose, Sid));

        _time.Advance(TimeSpan.FromSeconds(1));
        var second = _codes.Issue(Purpose, Sid)!;
        Assert.NotEqual(first.Code, second.Code); // 1 in 10^8 chance of a false failure
        Assert.Equal(CodeCheckOutcome.Rejected, _codes.Verify(Purpose, Sid, first.Code));
        Assert.Equal(CodeCheckOutcome.Accepted, _codes.Verify(Purpose, Sid, second.Code));
    }

    [Fact]
    public void A_code_only_works_for_its_own_purpose_and_account_and_wrong_ones_cost_it_nothing()
    {
        var issued = _codes.Issue(Purpose, Sid)!;

        for (var i = 0; i < OneTimeCodeService.MaxTries; i++)
        {
            Assert.Equal(CodeCheckOutcome.Rejected, _codes.Verify("other-purpose", Sid, issued.Code));
            Assert.Equal(CodeCheckOutcome.Rejected, _codes.Verify(Purpose, "S-1-5-21-1-2-3-1106", issued.Code));
        }

        Assert.Equal(CodeCheckOutcome.Accepted, _codes.Verify(Purpose, Sid.ToLowerInvariant(), issued.Code));
    }

    [Fact]
    public void Spaces_and_dashes_in_a_typed_code_are_ignored()
    {
        var issued = _codes.Issue(Purpose, Sid)!;

        Assert.Equal(CodeCheckOutcome.Accepted, _codes.Verify(Purpose, Sid, $" {issued.Code[..4]} - {issued.Code[4..]} "));
    }

    [Fact]
    public void An_issued_code_never_prints_its_value()
    {
        var issued = _codes.Issue(Purpose, Sid)!;

        Assert.DoesNotContain(issued.Code, issued.ToString(), StringComparison.Ordinal);
    }
}
