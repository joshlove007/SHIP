using Microsoft.Extensions.Time.Testing;
using Ship.Broker.Core;
using Ship.Broker.Core.Profile;
using Ship.Channel;
using Ship.Core.Profile;

namespace Ship.Tests.Broker;

public class ProfileTests
{
    private const string PortalSession = TestBroker.PortalSession;

    private readonly FakeTimeProvider _time = TestBroker.Clock();
    private readonly FakeDirectory _directory = new();
    private readonly Dictionary<string, string?> _policy = [];
    private IBrokerRequestHandler? _broker;

    private IBrokerRequestHandler Broker => _broker ??= TestBroker.Create(_directory, _time, policy: _policy);

    private Task<BrokerResponse> SendAsync(string operation, object? payload) => Broker.SendAsync(_time, operation, payload);

    private Task<SessionRequest> SignInAsync() => Broker.SignInAsync(_time);
    private async Task<BrokerResponse> UpdateAsync(Dictionary<string, string?> values, SessionRequest? session = null) =>
        await SendAsync(ProfileOperations.Update, new ProfileUpdateRequest(session ?? await SignInAsync(), values));

    private async Task<BrokerResponse> SetPhotoAsync(byte[] photo, byte[] thumbnail) =>
        await SendAsync(ProfileOperations.SetPhoto, new ProfilePhotoRequest(await SignInAsync(), photo, thumbnail));

    [Theory]
    [InlineData(ProfileOperations.Update, BrokerErrorCodes.Busy)]
    [InlineData(ProfileOperations.SetPhoto, BrokerErrorCodes.Busy)]
    [InlineData(ProfileOperations.RemovePhoto, BrokerErrorCodes.Busy)]
    [InlineData(ContactVerificationOperations.ConfirmProfile, BrokerErrorCodes.Busy)]
    [InlineData(QuestionsOperations.Save, BrokerErrorCodes.Busy)]
    [InlineData(AuthenticatorOperations.ConfirmSetup, BrokerErrorCodes.Busy)]
    [InlineData(AuthenticatorOperations.NewRecoveryCodes, BrokerErrorCodes.Busy)]
    [InlineData(AuthenticatorOperations.Remove, BrokerErrorCodes.Busy)]
    // The directory checks the current password itself, and wrong ones mustn't hold up everyone else's changes.
    [InlineData(BrokerOperations.ChangePassword, BrokerErrorCodes.InvalidRequest)]
    public async Task Changes_users_make_to_their_own_account_wait_for_other_directory_changes(string operation, string expected)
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
        Assert.Equal(expected, response.ErrorCode);
        held.Dispose();
    }

    [Theory]
    [InlineData("otherMailbox", "jordan@new.example")]
    [InlineData("otherMailbox", "")]
    [InlineData("mobile", "+1 555 010 0199")]
    [InlineData("mobile", "")]
    public async Task Changing_recovery_details_needs_a_recent_sign_in(string attribute, string value)
    {
        var session = await SignInAsync();
        _time.Advance(TimeSpan.FromMinutes(16));

        var stale = await UpdateAsync(new() { [attribute] = value }, session);
        Assert.Empty(_directory.WriteAttempts);
        var fresh = await UpdateAsync(new() { [attribute] = value });

        Assert.Equal(ProfileErrorCodes.ReauthenticationRequired, stale.ErrorCode);
        Assert.True(fresh.Success, fresh.ErrorMessage);
    }

    [Fact]
    public async Task How_recent_the_sign_in_must_be_is_a_profile_setting()
    {
        _policy["Profile:SaveMaxSignInAge"] = "00:01:00";
        var session = await SignInAsync();
        _time.Advance(TimeSpan.FromMinutes(2));

        var response = await UpdateAsync(new() { ["mobile"] = "+1 555 010 0199" }, session);

        Assert.Equal(ProfileErrorCodes.ReauthenticationRequired, response.ErrorCode);
    }

    [Fact]
    public async Task Allowed_attributes_are_validated_and_written_as_the_user_to_their_own_entry()
    {
        var response = await UpdateAsync(new() { ["otherMailbox"] = "  jordan@new.example ", ["mobile"] = "+1  555 010 0199" });

        Assert.True(response.Success, response.ErrorMessage);
        Assert.Equal(["otherMailbox", "mobile"], response.PayloadAs<ProfileChangeResult>()!.Changed);
        Assert.Equal("jordan@new.example", _directory.Written(FakeDirectory.Jordan, "otherMailbox")!.Text);
        Assert.Equal("+1 555 010 0199", _directory.Written(FakeDirectory.Jordan, "mobile")!.Text);
        var attempt = Assert.Single(_directory.WriteAttempts);
        Assert.Equal((FakeDirectory.Jordan.DistinguishedName, WriteAs.User), (attempt.DistinguishedName, attempt.WriteAs));
    }

    [Fact]
    public async Task An_empty_value_clears_the_attribute()
    {
        var response = await UpdateAsync(new() { ["mobile"] = "  " });

        Assert.True(response.Success, response.ErrorMessage);
        Assert.True(_directory.Written(FakeDirectory.Jordan, "mobile")!.Clears);
    }

    [Theory]
    [InlineData("jordan@example.test")]
    [InlineData("Jordan@EXAMPLE.TEST")]
    public async Task A_recovery_email_at_the_users_own_sign_in_domain_is_refused(string email)
    {
        var response = await UpdateAsync(new() { ["otherMailbox"] = email });

        Assert.Equal(ProfileErrorCodes.InvalidValue, response.ErrorCode);
        Assert.Contains("@example.test", response.ErrorMessage, StringComparison.Ordinal);
        Assert.Empty(_directory.WriteAttempts);
    }

    [Fact]
    public async Task Changes_need_a_valid_session()
    {
        var session = await SignInAsync();

        var forged = await UpdateAsync(new() { ["mobile"] = "+1 555 010 0199" }, session with { Ticket = session.Ticket + "x" });
        var otherBrowser = await UpdateAsync(new() { ["mobile"] = "+1 555 010 0199" }, session with { PortalSessionId = "another-portal-session-1234" });
        var photo = await SendAsync(ProfileOperations.RemovePhoto, new SessionRequest("not-a-ticket", PortalSession));

        Assert.All([forged, otherBrowser, photo], response => Assert.Equal(BrokerErrorCodes.InvalidSession, response.ErrorCode));
        Assert.Empty(_directory.WriteAttempts);
    }

    [Theory]
    [InlineData("mail")]
    [InlineData("displayName")]
    [InlineData("jpegPhoto")]
    [InlineData("userAccountControl")]
    public async Task Attributes_outside_the_allow_list_are_refused_and_nothing_is_written(string attribute)
    {
        var response = await UpdateAsync(new() { ["mobile"] = "+1 555 010 0199", [attribute] = "x" });

        Assert.Equal(ProfileErrorCodes.NotEditable, response.ErrorCode);
        Assert.Empty(_directory.WriteAttempts);
    }

    [Fact]
    public async Task The_policy_can_narrow_the_editable_attributes_and_unknown_names_in_it_are_ignored()
    {
        _policy["Profile:EditableAttributes:0"] = "mobile";
        _policy["Profile:EditableAttributes:1"] = "description";
        var session = await SignInAsync();

        var options = await SendAsync(ProfileOperations.GetOptions, session);
        var recovery = await UpdateAsync(new() { ["otherMailbox"] = "jordan@new.example" }, session);
        var description = await UpdateAsync(new() { ["description"] = "hello" }, session);

        Assert.Equal(["mobile"], options.PayloadAs<ProfileEditingOptions>()!.EditableAttributes);
        Assert.Equal(ProfileErrorCodes.NotEditable, recovery.ErrorCode);
        Assert.Equal(ProfileErrorCodes.NotEditable, description.ErrorCode);
        Assert.Empty(_directory.WriteAttempts);
    }

    [Fact]
    public async Task The_default_options_offer_both_fields_and_the_photo()
    {
        var options = (await SendAsync(ProfileOperations.GetOptions, await SignInAsync())).PayloadAs<ProfileEditingOptions>()!;

        Assert.Equal(["otherMailbox", "mobile"], options.EditableAttributes);
        Assert.True(options.PhotoEnabled);
    }

    [Theory]
    [InlineData("otherMailbox", "not-an-email")]
    [InlineData("otherMailbox", "jordan@localhost")]
    [InlineData("otherMailbox", "two@at@example.com")]
    [InlineData("otherMailbox", "spaces in@example.com")]
    [InlineData("otherMailbox", "<script>@example.com")]
    [InlineData("mobile", "call me")]
    [InlineData("mobile", "12345")]
    [InlineData("mobile", "+1 555 010 0100 0000 0000")]
    [InlineData("mobile", "555-0100; DROP")]
    public async Task Invalid_values_are_refused_and_nothing_is_written(string attribute, string value)
    {
        var response = await UpdateAsync(new() { [attribute] = value });

        Assert.Equal(ProfileErrorCodes.InvalidValue, response.ErrorCode);
        Assert.Empty(_directory.WriteAttempts);
    }

    [Fact]
    public async Task Overlong_values_are_refused()
    {
        var response = await UpdateAsync(new() { ["otherMailbox"] = new string('a', 64) + "@" + string.Join('.', Enumerable.Repeat(new string('b', 60), 4)) + ".com" });

        Assert.Equal(ProfileErrorCodes.InvalidValue, response.ErrorCode);
        Assert.Empty(_directory.WriteAttempts);
    }

    [Fact]
    public async Task When_the_user_lacks_the_right_an_allow_listed_attribute_is_written_with_the_brokers_rights()
    {
        _directory.UserWritable.Remove("otherMailbox");

        var response = await UpdateAsync(new() { ["otherMailbox"] = "jordan@new.example" });

        Assert.True(response.Success, response.ErrorMessage);
        Assert.Equal([WriteAs.User, WriteAs.Broker], _directory.WriteAttempts.Select(attempt => attempt.WriteAs));
        Assert.All(_directory.WriteAttempts, attempt => Assert.Equal(FakeDirectory.Jordan.DistinguishedName, attempt.DistinguishedName));
        Assert.Equal("jordan@new.example", _directory.Written(FakeDirectory.Jordan, "otherMailbox")!.Text);
    }

    [Fact]
    public async Task Without_a_broker_writable_entry_the_users_own_rights_decide()
    {
        _policy["Profile:BrokerWritableAttributes:0"] = "jpegPhoto";
        _directory.UserWritable.Remove("otherMailbox");

        var response = await UpdateAsync(new() { ["otherMailbox"] = "jordan@new.example" });

        Assert.Equal(BrokerErrorCodes.Denied, response.ErrorCode);
        Assert.Equal([WriteAs.User], _directory.WriteAttempts.Select(attempt => attempt.WriteAs));
    }

    [Fact]
    public async Task An_empty_broker_writable_list_turns_the_fallback_off()
    {
        _policy["Profile:BrokerWritableAttributes"] = BrokerPolicy.EmptyList;
        _directory.UserWritable.Clear();

        var response = await SetPhotoAsync(TestJpeg.Photo(), TestJpeg.Thumbnail());

        Assert.Equal(BrokerErrorCodes.Denied, response.ErrorCode);
        Assert.DoesNotContain(_directory.WriteAttempts, attempt => attempt.WriteAs == WriteAs.Broker);
    }

    [Fact]
    public async Task In_a_mixed_change_the_broker_writes_only_the_allow_listed_part()
    {
        _policy["Profile:BrokerWritableAttributes:0"] = "otherMailbox";
        _directory.UserWritable.Remove("otherMailbox");

        var response = await UpdateAsync(new() { ["otherMailbox"] = "jordan@new.example", ["mobile"] = "+1 555 010 0199" });

        Assert.True(response.Success, response.ErrorMessage);
        Assert.Equal(
            [(WriteAs.User, "otherMailbox,mobile"), (WriteAs.User, "mobile"), (WriteAs.Broker, "otherMailbox")],
            _directory.WriteAttempts.Select(attempt => (attempt.WriteAs, string.Join(',', attempt.Attributes))));
    }

    [Fact]
    public async Task In_a_mixed_change_nothing_is_written_when_the_user_may_not_write_the_rest()
    {
        _policy["Profile:BrokerWritableAttributes:0"] = "otherMailbox";
        _directory.UserWritable.Clear();

        var response = await UpdateAsync(new() { ["otherMailbox"] = "jordan@new.example", ["mobile"] = "+1 555 010 0199" });

        Assert.Equal(BrokerErrorCodes.Denied, response.ErrorCode);
        Assert.DoesNotContain(_directory.WriteAttempts, attempt => attempt.WriteAs == WriteAs.Broker);
        Assert.Null(_directory.Written(FakeDirectory.Jordan, "otherMailbox"));
    }

    [Fact]
    public async Task When_the_brokers_part_of_a_mixed_change_fails_the_answer_says_the_rest_was_saved()
    {
        _policy["Profile:BrokerWritableAttributes:0"] = "otherMailbox";
        _directory.UserWritable.Remove("otherMailbox");
        _directory.BrokerLacksRights = true;

        var response = await UpdateAsync(new() { ["otherMailbox"] = "jordan@new.example", ["mobile"] = "+1 555 010 0199" });

        Assert.Equal(ProfileErrorCodes.PartlySaved, response.ErrorCode);
        Assert.NotNull(_directory.Written(FakeDirectory.Jordan, "mobile"));
        Assert.Null(_directory.Written(FakeDirectory.Jordan, "otherMailbox"));
    }

    [Fact]
    public async Task A_value_the_directory_refuses_is_reported()
    {
        _directory.RefusedAttributes.Add("mobile");

        var response = await UpdateAsync(new() { ["mobile"] = "+1 555 010 0199" });

        Assert.Equal(ProfileErrorCodes.InvalidValue, response.ErrorCode);
    }

    [Fact]
    public async Task A_valid_photo_and_thumbnail_are_written_together()
    {
        var photo = TestJpeg.Photo();
        var thumbnail = TestJpeg.Thumbnail();

        var response = await SetPhotoAsync(photo, thumbnail);

        Assert.True(response.Success, response.ErrorMessage);
        Assert.Equal(photo, _directory.Written(FakeDirectory.Jordan, "jpegPhoto")!.Binary);
        Assert.Equal(thumbnail, _directory.Written(FakeDirectory.Jordan, "thumbnailPhoto")!.Binary);
        Assert.Equal(["jpegPhoto,thumbnailPhoto"], _directory.WriteAttempts.Select(attempt => string.Join(',', attempt.Attributes)));
    }

    [Fact]
    public async Task A_small_progressive_photo_is_accepted()
    {
        var response = await SetPhotoAsync(TestJpeg.Create(200, 200, 9_000, frameMarker: 0xC2), TestJpeg.Thumbnail());

        Assert.True(response.Success, response.ErrorMessage);
    }

    public static TheoryData<string, byte[], byte[]> BadPhotos => new()
    {
        { "PNG renamed to .jpg", [0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, .. new byte[2000]], TestJpeg.Thumbnail() },
        { "random bytes", [.. Enumerable.Range(0, 3000).Select(i => (byte)(i * 7))], TestJpeg.Thumbnail() },
        { "JPEG markers with no frame header", [0xFF, 0xD8, 0xFF, 0xDA, 0x00, 0x02, 0x00, 0xFF, 0xD9], TestJpeg.Thumbnail() },
        { "data appended after the image", [.. TestJpeg.Photo(), .. "<?php ?>"u8.ToArray()], TestJpeg.Thumbnail() },
        { "junk hidden between two end markers", [.. TestJpeg.Photo(), .. "<?php ?>"u8.ToArray(), 0xFF, 0xD9], TestJpeg.Thumbnail() },
        { "a frame header but no scan", [.. TestJpeg.Photo()[..39], .. new byte[20_000], 0xFF, 0xD9], TestJpeg.Thumbnail() },
        { "truncated segment", TestJpeg.Photo()[..30], TestJpeg.Thumbnail() },
        { "too many bytes", TestJpeg.Create(512, 512, ProfilePhotoLimits.MaxPhotoBytes + 1), TestJpeg.Thumbnail() },
        { "too large", TestJpeg.Create(1024, 1024, 40_000), TestJpeg.Thumbnail() },
        { "not square", TestJpeg.Create(512, 384, 40_000), TestJpeg.Thumbnail() },
        { "too small", TestJpeg.Create(64, 64, 2_000), TestJpeg.Thumbnail() },
        { "lossless JPEG", TestJpeg.Create(512, 512, 40_000, frameMarker: 0xC3), TestJpeg.Thumbnail() },
        { "thumbnail wrong size", TestJpeg.Photo(), TestJpeg.Create(128, 128, 4_000) },
        { "thumbnail too many bytes", TestJpeg.Photo(), TestJpeg.Create(96, 96, ProfilePhotoLimits.MaxThumbnailBytes + 1) },
        { "thumbnail not a JPEG", TestJpeg.Photo(), [0x47, 0x49, 0x46, 0x38, .. new byte[100]] },
    };

    [Theory]
    [MemberData(nameof(BadPhotos))]
    public async Task Anything_but_a_right_sized_JPEG_is_refused(string reason, byte[] photo, byte[] thumbnail)
    {
        var response = await SetPhotoAsync(photo, thumbnail);

        Assert.True(ProfileErrorCodes.InvalidPhoto == response.ErrorCode, $"{reason}: {response.ErrorCode}");
        Assert.Empty(_directory.WriteAttempts);
    }

    [Fact]
    public async Task Removing_the_photo_clears_both_attributes()
    {
        var response = await SendAsync(ProfileOperations.RemovePhoto, await SignInAsync());

        Assert.True(response.Success, response.ErrorMessage);
        Assert.True(_directory.Written(FakeDirectory.Jordan, "jpegPhoto")!.Clears);
        Assert.True(_directory.Written(FakeDirectory.Jordan, "thumbnailPhoto")!.Clears);
    }

    [Fact]
    public async Task Photo_changes_can_be_turned_off()
    {
        _policy["Profile:PhotoEnabled"] = "false";
        var session = await SignInAsync();

        var options = await SendAsync(ProfileOperations.GetOptions, session);
        var set = await SendAsync(ProfileOperations.SetPhoto, new ProfilePhotoRequest(session, TestJpeg.Photo(), TestJpeg.Thumbnail()));
        var remove = await SendAsync(ProfileOperations.RemovePhoto, session);

        Assert.False(options.PayloadAs<ProfileEditingOptions>()!.PhotoEnabled);
        Assert.Equal(ProfileErrorCodes.PhotoDisabled, set.ErrorCode);
        Assert.Equal(ProfileErrorCodes.PhotoDisabled, remove.ErrorCode);
        Assert.Empty(_directory.WriteAttempts);
    }

    [Fact]
    public async Task A_photo_the_user_may_not_write_is_written_with_the_brokers_rights_by_default()
    {
        _directory.UserWritable.Remove("jpegPhoto");

        var response = await SetPhotoAsync(TestJpeg.Photo(), TestJpeg.Thumbnail());

        Assert.True(response.Success, response.ErrorMessage);
        Assert.Equal(WriteAs.Broker, _directory.WriteAttempts[^1].WriteAs);
    }

    [Fact]
    public async Task When_the_broker_lacks_the_right_too_the_change_is_denied()
    {
        _directory.UserWritable.Clear();
        _directory.BrokerLacksRights = true;

        var response = await SetPhotoAsync(TestJpeg.Photo(), TestJpeg.Thumbnail());

        Assert.Equal(BrokerErrorCodes.Denied, response.ErrorCode);
    }

    [Fact]
    public async Task Malformed_requests_are_refused()
    {
        var session = await SignInAsync();

        var noValues = await SendAsync(ProfileOperations.Update, new { session });
        var duplicate = await SendAsync(ProfileOperations.Update, new ProfileUpdateRequest(session, new Dictionary<string, string?> { ["mobile"] = "+1 555 010 0199", ["MOBILE"] = "+1 555 010 0198" }));
        var noPhoto = await SendAsync(ProfileOperations.SetPhoto, new { session, thumbnail = TestJpeg.Thumbnail() });

        Assert.All([noValues, duplicate, noPhoto], response => Assert.Equal(BrokerErrorCodes.InvalidRequest, response.ErrorCode));
        Assert.Empty(_directory.WriteAttempts);
    }

    [Theory]
    [InlineData("name@example.com", "name@example.com")]
    [InlineData(" first.last+tag@mail.example.co.uk ", "first.last+tag@mail.example.co.uk")]
    [InlineData("(555) 010-0100", "(555) 010-0100")]
    [InlineData("+44  20 7946 0958", "+44 20 7946 0958")]
    [InlineData("", null)]
    public void Valid_values_are_trimmed_and_tidied(string value, string? expected)
    {
        var field = ProfileFields.Find(value.Contains('@', StringComparison.Ordinal) || value.Length == 0 ? "otherMailbox" : "mobile")!;

        var check = ProfileFields.Check(field, value);

        Assert.True(check.IsValid, check.Error);
        Assert.Equal(expected, check.Value);
    }
}
