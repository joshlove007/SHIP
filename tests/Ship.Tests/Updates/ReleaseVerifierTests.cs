using System.Security.Cryptography;
using System.Text;
using Ship.Broker.Core.Updates;
using Ship.Channel;

namespace Ship.Tests.Updates;

public sealed class ReleaseVerifierTests : IDisposable
{
    private readonly ReleaseSigning _release = new();
    private readonly ReleaseSigning _spare = new();
    private readonly ReleaseSigning _stranger = new();

    private ReleaseVerifier Verifier => new([_release.PublicPem, _spare.PublicPem]);

    public void Dispose()
    {
        _release.Dispose();
        _spare.Dispose();
        _stranger.Dispose();
    }

    [Fact]
    public async Task A_genuine_release_is_trusted_and_its_file_matches()
    {
        var manifest = ReleaseSigning.Manifest();
        var check = Verifier.CheckManifest(manifest, _release.Sign(manifest), "1.6.0", "1.5.3+abc", "ship-broker.exe");

        Assert.True(check.IsTrusted, check.Reason);
        Assert.Equal("1.6.0", check.Verified!.Manifest.Version);
        Assert.Equal(ReleaseVerifier.KeyId(_release.Key), check.Verified.KeyId);
        using var file = new MemoryStream(ReleaseSigning.Exe);
        var (matches, sha256) = await ReleaseVerifier.CheckFileAsync(check.Verified, "ship-broker.exe", file, TestContext.Current.CancellationToken);
        Assert.True(matches);
        Assert.Equal(ReleaseSigning.Sha256(ReleaseSigning.Exe), sha256);
    }

    [Fact]
    public void The_spare_key_is_trusted_too()
    {
        var manifest = ReleaseSigning.Manifest();
        var check = Verifier.CheckManifest(manifest, _spare.Sign(manifest), "1.6.0", "1.5.3", "ship-broker.exe");

        Assert.True(check.IsTrusted, check.Reason);
        Assert.Equal(ReleaseVerifier.KeyId(_spare.Key), check.Verified!.KeyId);
    }

    [Fact]
    public void Another_key_is_refused()
    {
        var manifest = ReleaseSigning.Manifest();
        Assert.Equal(ReleaseRefusal.BadSignature, Verifier.CheckManifest(manifest, _stranger.Sign(manifest), "1.6.0", "1.5.3", "ship-broker.exe").Refusal);
    }

    [Fact]
    public void No_pinned_key_trusts_nothing()
    {
        var manifest = ReleaseSigning.Manifest();
        var verifier = new ReleaseVerifier([]);

        Assert.False(verifier.HasKeys);
        Assert.Equal(ReleaseRefusal.NoKeys, verifier.CheckManifest(manifest, _release.Sign(manifest), "1.6.0", "1.5.3", "ship-broker.exe").Refusal);
    }

    [Fact]
    public void One_byte_changed_in_the_manifest_or_signature_is_refused()
    {
        var manifest = ReleaseSigning.Manifest();
        var signature = _release.Sign(manifest);
        for (var i = 0; i < manifest.Length; i += 7)
        {
            var changed = (byte[])manifest.Clone();
            changed[i] ^= 0x01;
            Assert.Equal(ReleaseRefusal.BadSignature, Verifier.CheckManifest(changed, signature, "1.6.0", "1.5.3", "ship-broker.exe").Refusal);
        }

        for (var i = 0; i < signature.Length; i++)
        {
            var changed = (byte[])signature.Clone();
            changed[i] ^= 0x01;
            Assert.Equal(ReleaseRefusal.BadSignature, Verifier.CheckManifest(manifest, changed, "1.6.0", "1.5.3", "ship-broker.exe").Refusal);
        }

        // Trailing bytes after the signed ones aren't ignored either.
        Assert.Equal(ReleaseRefusal.BadSignature, Verifier.CheckManifest([.. manifest, (byte)'\n'], signature, "1.6.0", "1.5.3", "ship-broker.exe").Refusal);
    }

    [Fact]
    public async Task One_byte_changed_in_the_file_is_refused()
    {
        var manifest = ReleaseSigning.Manifest();
        var verified = Verifier.CheckManifest(manifest, _release.Sign(manifest), "1.6.0", "1.5.3", "ship-broker.exe").Verified!;
        var changed = (byte[])ReleaseSigning.Exe.Clone();
        changed[^1] ^= 0x01;
        using var file = new MemoryStream(changed);

        var (matches, _) = await ReleaseVerifier.CheckFileAsync(verified, "ship-broker.exe", file, TestContext.Current.CancellationToken);

        Assert.False(matches);
    }

    [Theory]
    [InlineData("other-product", ReleaseKeys.Repository, "1.6.0", ReleaseRefusal.WrongProduct)]
    [InlineData("ship-broker", "someone/SHIP", "1.6.0", ReleaseRefusal.WrongRepository)]
    [InlineData("ship-broker", ReleaseKeys.Repository, "1.6.1", ReleaseRefusal.WrongVersion)]
    [InlineData("ship-broker", ReleaseKeys.Repository, "v1.6.0", ReleaseRefusal.WrongVersion)]
    public void A_signed_manifest_for_something_else_is_refused(string product, string repository, string version, ReleaseRefusal refusal)
    {
        var manifest = ReleaseSigning.Manifest(version, product, repository);
        Assert.Equal(refusal, Verifier.CheckManifest(manifest, _release.Sign(manifest), "1.6.0", "1.5.3", "ship-broker.exe").Refusal);
    }

    [Theory]
    [InlineData("1.6.0", "1.6.0", ReleaseRefusal.NotNewer)]
    [InlineData("1.6.0", "1.6.0+abc123", ReleaseRefusal.NotNewer)]
    [InlineData("1.6.0", "1.7.0", ReleaseRefusal.NotNewer)]
    [InlineData("1.6.0", "1.10.0", ReleaseRefusal.NotNewer)]
    [InlineData("1.6.0", "unknown", ReleaseRefusal.NotNewer)]
    [InlineData("1.6.0", null, ReleaseRefusal.NotNewer)]
    [InlineData("1.6.0-rc.1", "1.5.3", ReleaseRefusal.Prerelease)]
    [InlineData("1.6.0-rc.1", "1.6.0", ReleaseRefusal.NotNewer)]
    [InlineData("1.6.0-rc.2", "1.6.0-rc.10", ReleaseRefusal.NotNewer)]
    public void Never_the_same_an_older_or_a_prerelease_for_a_release(string candidate, string? running, ReleaseRefusal refusal)
    {
        var manifest = ReleaseSigning.Manifest(candidate);
        Assert.Equal(refusal, Verifier.CheckManifest(manifest, _release.Sign(manifest), candidate, running, "ship-broker.exe").Refusal);
    }

    [Theory]
    [InlineData("1.6.0-rc.2", "1.6.0-rc.1")]
    [InlineData("1.6.0", "1.6.0-rc.1")]
    [InlineData("1.5.10", "1.5.9")]
    [InlineData("2.0.0", "1.99.99")]
    public void Newer_versions_are_accepted(string candidate, string running)
    {
        var manifest = ReleaseSigning.Manifest(candidate);
        Assert.True(Verifier.CheckManifest(manifest, _release.Sign(manifest), candidate, running, "ship-broker.exe").IsTrusted);
    }

    [Fact]
    public void The_daily_check_takes_whatever_newer_version_is_signed()
    {
        var manifest = ReleaseSigning.Manifest("1.7.0");
        Assert.True(Verifier.CheckManifest(manifest, _release.Sign(manifest), expectedVersion: null, "1.5.3", "ship-broker.exe").IsTrusted);
    }

    [Fact]
    public void A_file_the_manifest_doesnt_list_or_lists_badly_is_refused()
    {
        var manifest = ReleaseSigning.Manifest();
        Assert.Equal(ReleaseRefusal.NoFile, Verifier.CheckManifest(manifest, _release.Sign(manifest), "1.6.0", "1.5.3", "ship-broker-linux-arm64").Refusal);

        var badHash = ReleaseSigning.Manifest(files: new Dictionary<string, string> { ["ship-broker.exe"] = "not-a-hash" });
        Assert.Equal(ReleaseRefusal.NoFile, Verifier.CheckManifest(badHash, _release.Sign(badHash), "1.6.0", "1.5.3", "ship-broker.exe").Refusal);
    }

    [Fact]
    public void Oversized_or_empty_input_is_refused_before_anything_else()
    {
        var big = new byte[ReleaseVerifier.MaxManifestBytes + 1];
        Assert.Equal(ReleaseRefusal.TooLarge, Verifier.CheckManifest(big, _release.Sign(big), "1.6.0", "1.5.3", "ship-broker.exe").Refusal);
        var manifest = ReleaseSigning.Manifest();
        Assert.Equal(ReleaseRefusal.TooLarge, Verifier.CheckManifest(manifest, new byte[ReleaseVerifier.MaxSignatureBytes + 1], "1.6.0", "1.5.3", "ship-broker.exe").Refusal);
        Assert.Equal(ReleaseRefusal.TooLarge, Verifier.CheckManifest(manifest, [], "1.6.0", "1.5.3", "ship-broker.exe").Refusal);
    }

    [Fact]
    public void A_signed_manifest_that_isnt_one_is_refused()
    {
        foreach (var text in new[] { "not json", "[]", """{"product":"ship-broker"}""", """{"product":"ship-broker","product":"ship-broker","repository":"x","version":"1.6.0","commit":"c","files":{}}""" })
        {
            var manifest = Encoding.UTF8.GetBytes(text);
            Assert.Equal(ReleaseRefusal.Unreadable, Verifier.CheckManifest(manifest, _release.Sign(manifest), "1.6.0", "1.5.3", "ship-broker.exe").Refusal);
        }
    }

    [Fact]
    public async Task An_oversized_file_is_refused()
    {
        var manifest = ReleaseSigning.Manifest();
        var verified = Verifier.CheckManifest(manifest, _release.Sign(manifest), "1.6.0", "1.5.3", "ship-broker.exe").Verified!;
        await using var file = new EndlessStream();

        var (matches, _) = await ReleaseVerifier.CheckFileAsync(verified, "ship-broker.exe", file, TestContext.Current.CancellationToken);

        Assert.False(matches);
    }

    [Fact]
    public void Only_public_P256_keys_can_be_pinned()
    {
        using var p384 = ECDsa.Create(ECCurve.NamedCurves.nistP384);
        using var rsa = RSA.Create(2048);

        Assert.Throws<ArgumentException>(() => new ReleaseVerifier([p384.ExportSubjectPublicKeyInfoPem()]));
        Assert.Throws<ArgumentException>(() => new ReleaseVerifier([rsa.ExportSubjectPublicKeyInfoPem()]));
        Assert.Throws<ArgumentException>(() => new ReleaseVerifier([_release.Key.ExportPkcs8PrivateKeyPem()]));
        Assert.Throws<ArgumentException>(() => new ReleaseVerifier(["not a key"]));
    }

    [Fact]
    public void The_keys_compiled_in_are_valid_public_keys()
    {
        var verifier = new ReleaseVerifier();

        Assert.Equal(ReleaseKeys.AreSet, verifier.HasKeys);
        Assert.All(ReleaseKeys.Pinned, pem => Assert.DoesNotContain("PRIVATE", pem, StringComparison.OrdinalIgnoreCase));
        Assert.Equal(ReleaseKeys.Pinned.Count, ReleaseKeys.Pinned.Distinct(StringComparer.Ordinal).Count());
    }

    [Theory]
    [InlineData("1.2.3", "1.2.4", -1)]
    [InlineData("1.2.3-rc.1", "1.2.3", -1)]
    [InlineData("1.2.3-rc.2", "1.2.3-rc.10", -1)]
    [InlineData("1.2.3-alpha", "1.2.3-1", 1)]
    [InlineData("1.10.0", "1.9.9", 1)]
    [InlineData("2.0.0", "2.0.0", 0)]
    public void Versions_compare_by_SemVer(string left, string right, int expected)
    {
        Assert.True(ReleaseVersion.TryCompare(left, right, out var order));
        Assert.Equal(expected, order);
    }

    [Theory]
    [InlineData("")]
    [InlineData("v1.2.3")]
    [InlineData("1.2")]
    [InlineData("../1.2.3")]
    [InlineData("1.2.3/../x")]
    [InlineData("1.2.3+build")]
    [InlineData(" 1.2.3")]
    [InlineData("1.2.3\n")]
    [InlineData("1.2.3\r\n")]
    public void Only_plain_release_versions_are_versions(string text) => Assert.False(ReleaseVersion.IsValid(text));

    private sealed class EndlessStream : Stream
    {
        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => false;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
        public override void Flush() { }
        public override int Read(byte[] buffer, int offset, int count) => count;
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    }
}
