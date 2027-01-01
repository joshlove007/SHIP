using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Testing;
using Microsoft.Extensions.Time.Testing;
using Ship.Broker.Core.Authenticator;
using Ship.Broker.Core.Passkeys;
using Ship.Channel;
using Ship.Tests.Broker;
using Ship.WebAuthn;

namespace Ship.Tests.Passkeys;

/// <summary>Passkeys in My profile, through the broker's operations, and the parts of the WebAuthn core they rest on.</summary>
public sealed class PasskeyTests
{
    private const string Origin = "https://id.example.com";

    private readonly FakeTimeProvider _time = TestBroker.Clock();
    private readonly FakeDirectory _directory = new();
    private readonly LookupStore _store = new();
    private readonly FakeLogCollector _logs = new();
    private readonly Dictionary<string, string?> _policy = new()
    {
        ["Admin:Group"] = FakeDirectory.AdminGroup,
        ["Passkeys:Enabled"] = "true",
        ["Passkeys:SiteAddress"] = Origin,
    };
    private IBrokerRequestHandler? _broker;

    private static readonly Guid JordanId = Guid.NewGuid();

    public PasskeyTests() => _directory.Replace(FakeDirectory.Jordan with { ObjectGuid = JordanId });

    private IBrokerRequestHandler Broker => _broker ??= TestBroker.Create(
        _directory, _time, policy: _policy, logs: _logs, services: services => services.AddSingleton<IPasskeyStore>(_store));

    private Task<BrokerResponse> SendAsync(string operation, object payload) => Broker.SendAsync(_time, operation, payload);

    private async Task<string> BeginAsync(SessionRequest session)
    {
        var begun = await SendAsync(PasskeyOperations.BeginAdd, session);
        Assert.True(begun.Success, begun.ErrorMessage);
        return begun.PayloadAs<PasskeySetup>()!.OptionsJson;
    }

    private Task<BrokerResponse> CompleteAsync(SessionRequest session, string answer, string name = "Work laptop") =>
        SendAsync(PasskeyOperations.CompleteAdd, new PasskeyAddRequest(session, name, answer));

    private async Task<PasskeyStatus> MineAsync(SessionRequest session) => (await SendAsync(PasskeyOperations.Mine, session)).PayloadAs<PasskeyStatus>()!;

    [Fact]
    public async Task A_passkey_is_added_listed_and_removed_and_each_change_is_recorded()
    {
        var session = await Broker.SignInAsync(_time);
        var answer = SoftwareAuthenticator.Register(await BeginAsync(session), Origin, backupEligible: true);

        var added = await CompleteAsync(session, answer, "  Phone\u202E ");

        Assert.True(added.Success, added.ErrorMessage);
        var item = Assert.Single(added.PayloadAs<PasskeyStatus>()!.Items);
        Assert.Equal(("Phone", true, true), (item.Name, item.Synced, item.Works));
        Assert.Contains(_logs.GetSnapshot(), record => record.Id.Id == 7800);

        var removed = await SendAsync(PasskeyOperations.Remove, new PasskeyRemoveRequest(session, item.Id));

        Assert.Empty(removed.PayloadAs<PasskeyStatus>()!.Items);
        Assert.Contains(_logs.GetSnapshot(), record => record.Id.Id == 7801);
    }

    [Theory]
    [InlineData("origin")]
    [InlineData("challenge")]
    [InlineData("no user verification")]
    [InlineData("not json")]
    public async Task An_answer_that_doesnt_check_out_adds_nothing(string wrong)
    {
        var session = await Broker.SignInAsync(_time);
        var options = await BeginAsync(session);
        var answer = wrong switch
        {
            "origin" => SoftwareAuthenticator.Register(options, "https://id.example.net"),
            "challenge" => SoftwareAuthenticator.Register(options, Origin, challenge: "c29tZXRoaW5nIGVsc2U"),
            "no user verification" => SoftwareAuthenticator.Register(options, Origin, userVerified: false),
            _ => "{",
        };

        var response = await CompleteAsync(session, answer);

        Assert.Equal(PasskeyErrorCodes.NotAccepted, response.ErrorCode);
        Assert.Empty((await MineAsync(session)).Items);
        Assert.Contains(_logs.GetSnapshot(), record => record.Id.Id == 7802);
    }

    private static Passkey Stored(byte[] credentialId) =>
        new(System.Buffers.Text.Base64Url.EncodeToString(credentialId), [1, 2, 3], 0, true, true, PasskeyAttestation.None, Guid.Empty, [], "Key", "id.example.com",
            DateTimeOffset.UnixEpoch);

    [Fact]
    public async Task The_same_credential_id_twice_on_one_account_adds_it_once()
    {
        // Both started before either finished (two windows), so neither's exclude list has the other.
        var session = await Broker.SignInAsync(_time);
        var elsewhere = await SendAsync(BrokerOperations.SignInWithPassword,
            new PasswordSignInRequest("jordan.langley", FakeDirectory.Password, "another-browser-session"));
        var other = new SessionRequest(elsewhere.PayloadAs<SignInResult>()!.Ticket, "another-browser-session");
        var id = System.Security.Cryptography.RandomNumberGenerator.GetBytes(32);
        var firstOptions = await BeginAsync(session);
        var secondOptions = await BeginAsync(other);
        var first = await CompleteAsync(session, SoftwareAuthenticator.Register(firstOptions, Origin, credentialId: id));

        var again = await CompleteAsync(other, SoftwareAuthenticator.Register(secondOptions, Origin, credentialId: id));

        Assert.True(first.Success, first.ErrorMessage);
        Assert.Equal(PasskeyErrorCodes.NotAccepted, again.ErrorCode);
        Assert.Single(await _store.ReadAsync(JordanId, CancellationToken.None));
    }

    [Fact]
    public async Task A_credential_id_another_account_has_is_refused_without_saying_whose()
    {
        var other = Guid.NewGuid();
        var id = System.Security.Cryptography.RandomNumberGenerator.GetBytes(32);
        await _store.WriteAsync(other, [Stored(id)], CancellationToken.None);
        var session = await Broker.SignInAsync(_time);

        var refused = await CompleteAsync(session, SoftwareAuthenticator.Register(await BeginAsync(session), Origin, credentialId: id));
        var fresh = await CompleteAsync(session, SoftwareAuthenticator.Register(await BeginAsync(session), Origin));

        Assert.Equal(PasskeyErrorCodes.NotAccepted, refused.ErrorCode);
        Assert.DoesNotContain(other.ToString("D"), refused.ErrorMessage, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain(_logs.GetSnapshot(), record => record.Message.Contains(other.ToString("D"), StringComparison.OrdinalIgnoreCase));
        Assert.Single(await _store.ReadAsync(other, CancellationToken.None));
        Assert.True(fresh.Success, fresh.ErrorMessage);
        Assert.Single(await _store.ReadAsync(JordanId, CancellationToken.None));
    }

    [Fact]
    public async Task Two_accounts_saving_the_same_credential_id_at_once_get_it_for_one_of_them_only()
    {
        var folder = Path.Combine(Path.GetTempPath(), "ship-passkeys-" + Guid.NewGuid().ToString("N"));
        try
        {
            var file = new FilePasskeyStore(folder, path => File.Exists(path) ? File.ReadAllBytes(path) : null, (path, bytes) =>
            {
                Directory.CreateDirectory(folder);
                File.WriteAllBytes(path, bytes);
            });
            foreach (IPasskeyStore store in new IPasskeyStore[] { file, new InMemoryPasskeyStore() })
            {
                var passkey = Stored(System.Security.Cryptography.RandomNumberGenerator.GetBytes(32));
                var users = Enumerable.Range(0, 8).Select(_ => Guid.NewGuid()).ToArray();

                var results = await Task.WhenAll(users.Select(async user =>
                {
                    try
                    {
                        await Task.Yield();
                        await store.WriteAsync(user, [passkey], CancellationToken.None);
                        return true;
                    }
                    catch (PasskeyIdTakenException)
                    {
                        return false;
                    }
                }));

                Assert.Single(results, saved => saved);
                Assert.True(await store.IsTakenAsync(passkey.Id, CancellationToken.None));
                var holders = 0;
                foreach (var user in users)
                {
                    holders += (await store.ReadAsync(user, CancellationToken.None)).Count;
                }

                Assert.Equal(1, holders);
            }
        }
        finally
        {
            if (Directory.Exists(folder))
            {
                Directory.Delete(folder, recursive: true);
            }
        }
    }

    private static string TempFolder() => Path.Combine(Path.GetTempPath(), "ship-passkeys-" + Guid.NewGuid().ToString("N"));

    private static FilePasskeyStore PlainFiles(string folder, Func<string, byte[]?>? load = null) =>
        new(folder, load ?? (path => File.Exists(path) ? File.ReadAllBytes(path) : null), (path, bytes) =>
        {
            Directory.CreateDirectory(folder);
            File.WriteAllBytes(path, bytes);
        });

    private static void DeleteFolder(string folder)
    {
        if (Directory.Exists(folder))
        {
            Directory.Delete(folder, recursive: true);
        }

        
    }

    [Fact]
    public async Task Two_stores_opened_on_one_folder_still_let_only_one_save_an_id()
    {
        var folder = TempFolder();
        try
        {
            var stores = new[] { PlainFiles(folder), PlainFiles(folder + Path.DirectorySeparatorChar) };
            var passkey = Stored(System.Security.Cryptography.RandomNumberGenerator.GetBytes(32));
            var users = Enumerable.Range(0, 8).Select(_ => Guid.NewGuid()).ToArray();

            var results = await Task.WhenAll(users.Select(async (user, i) =>
            {
                try
                {
                    await Task.Yield();
                    await stores[i % 2].WriteAsync(user, [passkey], CancellationToken.None);
                    return true;
                }
                catch (PasskeyIdTakenException)
                {
                    return false;
                }
            }));

            Assert.Single(results, saved => saved);
        }
        finally
        {
            DeleteFolder(folder);
        }
    }

    [Fact]
    public async Task A_file_that_cant_be_read_right_now_fails_the_lookup_but_unusable_content_is_skipped()
    {
        var folder = TempFolder();
        try
        {
            var (locked, corrupt, undecryptable) = (Guid.NewGuid(), Guid.NewGuid(), Guid.NewGuid());
            var writer = PlainFiles(folder);
            var held = Stored([9, 9, 9]);
            await writer.WriteAsync(locked, [held], CancellationToken.None);
            await File.WriteAllTextAsync(Path.Combine(folder, corrupt.ToString("D") + ".bin"), "{ not json", CancellationToken.None);
            await File.WriteAllTextAsync(Path.Combine(folder, undecryptable.ToString("D") + ".bin"), "x", CancellationToken.None);
            var fail = true;
            var reader = PlainFiles(folder, path =>
                path.Contains(locked.ToString("D"), StringComparison.Ordinal) && fail ? throw new IOException("The file is in use.")
                : path.Contains(undecryptable.ToString("D"), StringComparison.Ordinal) ? throw new System.Security.Cryptography.CryptographicException("Can't decrypt.")
                : File.Exists(path) ? File.ReadAllBytes(path) : null);

            // The save checks every file again and fails; with no index left, a lookup has to read them too, and fails the same.
            await Assert.ThrowsAnyAsync<IOException>(() => reader.WriteAsync(Guid.NewGuid(), [held], CancellationToken.None));
            var lookup = await Assert.ThrowsAsync<PasskeyLookupException>(() => reader.IsTakenAsync(held.Id, CancellationToken.None));
            Assert.Contains(locked.ToString("D") + ".bin", lookup.File, StringComparison.Ordinal);

            fail = false;
            Assert.True(await reader.IsTakenAsync(held.Id, CancellationToken.None));
            Assert.False(await reader.IsTakenAsync(Stored([1]).Id, CancellationToken.None));
        }
        finally
        {
            DeleteFolder(folder);
        }
    }

    [Fact]
    public async Task The_index_is_built_once_kept_up_by_saves_and_built_again_by_every_add()
    {
        var folder = TempFolder();
        var elsewhere = TempFolder();
        try
        {
            var (ann, bob) = (Guid.NewGuid(), Guid.NewGuid());
            var loads = 0;
            var store = PlainFiles(folder, path =>
            {
                // Reads of other people's files only: a person's own save always reads their own file.
                if (!path.Contains(ann.ToString("D"), StringComparison.Ordinal))
                {
                    Interlocked.Increment(ref loads);
                }

                return File.Exists(path) ? File.ReadAllBytes(path) : null;
            });
            var phone = Stored([1, 1]);
            await store.WriteAsync(ann, [phone], CancellationToken.None);
            await store.WriteAsync(bob, [Stored([2, 2])], CancellationToken.None);
            Assert.True(await store.IsTakenAsync(phone.Id, CancellationToken.None));
            var built = loads;

            // A sign-in's counter update and another lookup read no file.
            await store.WriteAsync(ann, [phone with { SignCount = 7 }], CancellationToken.None);
            Assert.True(await store.IsTakenAsync(phone.Id, CancellationToken.None));
            await store.WriteAsync(ann, [], CancellationToken.None);
            Assert.False(await store.IsTakenAsync(phone.Id, CancellationToken.None));
            Assert.Equal(built, loads);

            // A file put back from a backup is noticed.
            var restored = Stored([3, 3]);
            await PlainFiles(elsewhere).WriteAsync(ann, [restored], CancellationToken.None);
            File.Copy(Path.Combine(elsewhere, ann.ToString("D") + ".bin"), Path.Combine(folder, ann.ToString("D") + ".bin"));
            // The save checks every file again, so it sees it; lookups after that use the index it built.
            await Assert.ThrowsAsync<PasskeyIdTakenException>(() => store.WriteAsync(bob, [restored], CancellationToken.None));
            Assert.True(await store.IsTakenAsync(restored.Id, CancellationToken.None));
        }
        finally
        {
            DeleteFolder(folder);
            DeleteFolder(elsewhere);
        }
    }

    [Fact]
    public async Task Removing_passkeys_and_a_sign_ins_count_need_nothing_from_other_peoples_files()
    {
        var folder = TempFolder();
        try
        {
            var (ann, bob) = (Guid.NewGuid(), Guid.NewGuid());
            var phone = Stored([5, 5]);
            var writer = PlainFiles(folder);
            await writer.WriteAsync(ann, [phone, Stored([5, 6])], CancellationToken.None);
            await writer.WriteAsync(bob, [Stored([6, 6])], CancellationToken.None);
            var otherReads = 0;
            var reader = PlainFiles(folder, path =>
            {
                if (path.Contains(bob.ToString("D"), StringComparison.Ordinal))
                {
                    otherReads++;
                    throw new IOException("The file is in use.");
                }

                return File.Exists(path) ? File.ReadAllBytes(path) : null;
            });
            File.SetLastWriteTimeUtc(Path.Combine(folder, bob.ToString("D") + ".bin"), DateTime.UtcNow.AddMinutes(1));

            await reader.WriteAsync(ann, [phone with { SignCount = 3 }], CancellationToken.None);
            await reader.WriteAsync(ann, [], CancellationToken.None);

            Assert.Equal(0, otherReads);
            Assert.Empty(await reader.ReadAsync(ann, CancellationToken.None));
            // Adding one does need everyone's, and says so rather than guessing.
            await Assert.ThrowsAsync<PasskeyLookupException>(() => reader.WriteAsync(ann, [Stored([7])], CancellationToken.None));
        }
        finally
        {
            DeleteFolder(folder);
        }
    }

    [Fact]
    public async Task An_id_two_people_already_had_stays_taken_until_the_last_of_them_removes_it()
    {
        var folder = TempFolder();
        var (first, second) = (TempFolder(), TempFolder());
        try
        {
            var (ann, bob, cy) = (Guid.NewGuid(), Guid.NewGuid(), Guid.NewGuid());
            var shared = Stored([8, 8]);
            // From before IDs were checked: each saved alone, then put in one folder.
            await PlainFiles(first).WriteAsync(ann, [shared], CancellationToken.None);
            await PlainFiles(second).WriteAsync(bob, [shared], CancellationToken.None);
            Directory.CreateDirectory(folder);
            File.Copy(Path.Combine(first, ann.ToString("D") + ".bin"), Path.Combine(folder, ann.ToString("D") + ".bin"));
            File.Copy(Path.Combine(second, bob.ToString("D") + ".bin"), Path.Combine(folder, bob.ToString("D") + ".bin"));
            var store = PlainFiles(folder);

            Assert.True(await store.IsTakenAsync(shared.Id, CancellationToken.None));
            await store.WriteAsync(ann, [], CancellationToken.None);
            Assert.True(await store.IsTakenAsync(shared.Id, CancellationToken.None));
            await Assert.ThrowsAsync<PasskeyIdTakenException>(() => store.WriteAsync(cy, [shared], CancellationToken.None));

            await store.WriteAsync(bob, [], CancellationToken.None);

            Assert.False(await store.IsTakenAsync(shared.Id, CancellationToken.None));
            await store.WriteAsync(cy, [shared], CancellationToken.None);
        }
        finally
        {
            DeleteFolder(folder);
            DeleteFolder(first);
            DeleteFolder(second);
        }
    }

    [Fact]
    public async Task A_folder_that_cant_be_listed_fails_the_lookup_and_only_a_missing_one_is_empty()
    {
        var parent = TempFolder();
        var unreadable = Path.Combine(parent, "passkeys");
        SkipWhenRoot();
        try
        {
            Directory.CreateDirectory(parent);
            if (OperatingSystem.IsWindows())
            {
                // A file where the folder should be: Windows can't list it, and says so.
                await File.WriteAllTextAsync(unreadable, "not a folder", CancellationToken.None);
            }
            else
            {
                // A folder this process may not list (Linux maps a file in its place to "not found").
                Directory.CreateDirectory(unreadable);
                File.SetUnixFileMode(unreadable, UnixFileMode.None);
            }

            await Assert.ThrowsAnyAsync<Exception>(() => PlainFiles(unreadable).IsTakenAsync(Stored([1]).Id, CancellationToken.None));
            Assert.False(await PlainFiles(Path.Combine(parent, "missing")).IsTakenAsync(Stored([1]).Id, CancellationToken.None));
        }
        finally
        {
            if (!OperatingSystem.IsWindows() && Directory.Exists(unreadable))
            {
                Reopen(unreadable);
            }

            DeleteFolder(parent);
        }
    }

    [Fact]
    public async Task Removing_all_of_someones_passkeys_never_reads_their_file_and_frees_their_ids()
    {
        var folder = TempFolder();
        try
        {
            var ann = Guid.NewGuid();
            var phone = Stored([4, 4]);
            var writer = PlainFiles(folder);
            await writer.WriteAsync(ann, [phone], CancellationToken.None);
            Assert.True(await writer.IsTakenAsync(phone.Id, CancellationToken.None));
            var annReads = 0;
            // Shares the writer's index, which is built now.
            var reader = PlainFiles(folder, path =>
            {
                if (path.Contains(ann.ToString("D"), StringComparison.Ordinal))
                {
                    annReads++;
                    throw new IOException("The file is in use.");
                }

                return File.Exists(path) ? File.ReadAllBytes(path) : null;
            });

            await reader.WriteAsync(ann, [], CancellationToken.None);

            Assert.Equal(0, annReads);
            Assert.False(File.Exists(Path.Combine(folder, ann.ToString("D") + ".bin")));
            Assert.False(await reader.IsTakenAsync(phone.Id, CancellationToken.None));
        }
        finally
        {
            DeleteFolder(folder);
        }
    }

    [Fact]
    public async Task A_file_replaced_behind_the_stores_back_is_seen_by_the_next_add()
    {
        var folder = TempFolder();
        var elsewhere = TempFolder();
        try
        {
            var (ann, bob) = (Guid.NewGuid(), Guid.NewGuid());
            var store = PlainFiles(folder);
            await store.WriteAsync(ann, [Stored([1, 1, 1])], CancellationToken.None);
            Assert.True(await store.IsTakenAsync(Stored([1, 1, 1]).Id, CancellationToken.None));
            var path = Path.Combine(folder, ann.ToString("D") + ".bin");
            var written = File.GetLastWriteTimeUtc(path);

            // Same length: an ID of the same size, in a file made the same way.
            var swapped = Stored([2, 2, 2]);
            await PlainFiles(elsewhere).WriteAsync(ann, [swapped], CancellationToken.None);
            var bytes = await File.ReadAllBytesAsync(Path.Combine(elsewhere, ann.ToString("D") + ".bin"), CancellationToken.None);
            Assert.Equal(new FileInfo(path).Length, bytes.Length);
            await File.WriteAllBytesAsync(path, bytes, CancellationToken.None);
            File.SetLastWriteTimeUtc(path, written);

            await Assert.ThrowsAsync<PasskeyIdTakenException>(() => store.WriteAsync(bob, [swapped], CancellationToken.None));
            Assert.True(await store.IsTakenAsync(swapped.Id, CancellationToken.None));
            Assert.False(await store.IsTakenAsync(Stored([1, 1, 1]).Id, CancellationToken.None));
        }
        finally
        {
            DeleteFolder(folder);
            DeleteFolder(elsewhere);
        }
    }

    [Fact]
    public async Task A_counter_save_keeps_everyone_elses_ids_and_only_moves_its_own()
    {
        var folder = TempFolder();
        try
        {
            var (ann, bob) = (Guid.NewGuid(), Guid.NewGuid());
            var store = PlainFiles(folder);
            var (phone, key, bobs) = (Stored([1, 2]), Stored([1, 3]), Stored([1, 4]));
            await store.WriteAsync(ann, [phone, key], CancellationToken.None);
            await store.WriteAsync(bob, [bobs], CancellationToken.None);
            Assert.True(await store.IsTakenAsync(bobs.Id, CancellationToken.None));

            await store.WriteAsync(ann, [phone with { SignCount = 2 }], CancellationToken.None);

            Assert.True(await store.IsTakenAsync(phone.Id, CancellationToken.None));
            Assert.False(await store.IsTakenAsync(key.Id, CancellationToken.None));
            Assert.True(await store.IsTakenAsync(bobs.Id, CancellationToken.None));
            await store.WriteAsync(bob, [bobs, key], CancellationToken.None);
            Assert.True(await store.IsTakenAsync(key.Id, CancellationToken.None));
        }
        finally
        {
            DeleteFolder(folder);
        }
    }

    [Fact]
    public async Task A_save_waits_for_another_processs_lock_on_the_folder_and_gives_up_after_a_while()
    {
        var folder = TempFolder();
        try
        {
            var store = PlainFiles(folder);
            var ann = Guid.NewGuid();
            // What a second broker's store holds while it checks and saves.
            Directory.CreateDirectory(folder);
            var other = new FileStream(Path.Combine(folder, FilePasskeyStore.LockName), FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None);
            try
            {
                var started = DateTime.UtcNow;
                await Assert.ThrowsAnyAsync<IOException>(() => store.WriteAsync(ann, [Stored([6, 1])], CancellationToken.None));
                Assert.True(DateTime.UtcNow - started >= TimeSpan.FromSeconds(1.5));

                var waiting = store.WriteAsync(ann, [Stored([6, 1])], CancellationToken.None);
                await Task.Delay(200, CancellationToken.None);
                Assert.False(waiting.IsCompleted);
                await other.DisposeAsync();
                await waiting;
            }
            finally
            {
                await other.DisposeAsync();
            }

            Assert.True(await store.IsTakenAsync(Stored([6, 1]).Id, CancellationToken.None));
        }
        finally
        {
            DeleteFolder(folder);
            
        }
    }

    [Fact]
    public async Task A_stray_file_in_the_folder_is_never_read_and_a_reset_without_a_folder_is_fine()
    {
        var folder = TempFolder();
        try
        {
            var store = PlainFiles(folder);
            await store.WriteAsync(Guid.NewGuid(), [], CancellationToken.None);
            Assert.False(Directory.Exists(folder));

            await store.WriteAsync(Guid.NewGuid(), [Stored([7, 1])], CancellationToken.None);
            // A file not named for an account, held open so any read of it would fail.
            await using var stray = new FileStream(Path.Combine(folder, "notes.bin"), FileMode.Create, FileAccess.ReadWrite, FileShare.None);

            await store.WriteAsync(Guid.NewGuid(), [Stored([7, 2])], CancellationToken.None);
            Assert.True(await store.IsTakenAsync(Stored([7, 1]).Id, CancellationToken.None));
        }
        finally
        {
            DeleteFolder(folder);
            
        }
    }

    [Fact]
    public async Task An_id_another_broker_removed_meanwhile_isnt_reported_taken_from_the_index()
    {
        var folder = TempFolder();
        try
        {
            var (ann, bob) = (Guid.NewGuid(), Guid.NewGuid());
            var phone = Stored([9, 1]);
            var store = PlainFiles(folder);
            await store.WriteAsync(ann, [phone], CancellationToken.None);
            Assert.True(await store.IsTakenAsync(phone.Id, CancellationToken.None));

            // Another broker resets ann's passkeys: the file goes without this process seeing it.
            File.Delete(Path.Combine(folder, ann.ToString("D") + ".bin"));

            Assert.False(await store.IsTakenAsync(phone.Id, CancellationToken.None));
            await store.WriteAsync(bob, [phone], CancellationToken.None);
            Assert.True(await store.IsTakenAsync(phone.Id, CancellationToken.None));
        }
        finally
        {
            DeleteFolder(folder);
        }
    }

    [Fact]
    public async Task A_save_that_fails_on_the_folder_leaves_the_next_add_reading_every_file()
    {
        SkipWhenRoot();
        var parent = TempFolder();
        var folder = Path.Combine(parent, "passkeys");
        var blocked = false;
        try
        {
            // The data folder the passkey folder (and its lock file) sits in.
            Directory.CreateDirectory(parent);
            var store = PlainFiles(folder);
            var ann = Guid.NewGuid();
            await store.WriteAsync(ann, [Stored([9, 2])], CancellationToken.None);
            Assert.True(await store.IsTakenAsync(Stored([9, 2]).Id, CancellationToken.None));
            var moved = parent + "-moved";
            if (OperatingSystem.IsWindows())
            {
                // The folder goes and a file takes its place: listing it fails.
                Directory.Move(folder, moved);
                await File.WriteAllTextAsync(folder, "not a folder", CancellationToken.None);
            }
            else
            {
                File.SetUnixFileMode(folder, UnixFileMode.None);
                blocked = true;
            }

            await Assert.ThrowsAnyAsync<Exception>(() => store.WriteAsync(Guid.NewGuid(), [Stored([9, 3])], CancellationToken.None));

            // Put right: the next add reads every file, whatever the quick index says.
            if (OperatingSystem.IsWindows())
            {
                File.Delete(folder);
                Directory.CreateDirectory(folder);
            }
            else
            {
                Reopen(folder);
                blocked = false;
            }

            // Meanwhile someone's file arrived that an index kept from before would never have.
            var bob = Guid.NewGuid();
            var elsewhere = TempFolder();
            await PlainFiles(elsewhere).WriteAsync(bob, [Stored([9, 4])], CancellationToken.None);
            File.Copy(Path.Combine(elsewhere, bob.ToString("D") + ".bin"), Path.Combine(folder, bob.ToString("D") + ".bin"));
            DeleteFolder(elsewhere);

            await Assert.ThrowsAsync<PasskeyIdTakenException>(() => store.AddAsync(Guid.NewGuid(), Stored([9, 4]), Max, requireEmpty: false, CancellationToken.None));
            Assert.True(await store.IsTakenAsync(Stored([9, 4]).Id, CancellationToken.None));
            if (Directory.Exists(moved))
            {
                Directory.Delete(moved, recursive: true);
            }
        }
        finally
        {
            if (blocked && !OperatingSystem.IsWindows())
            {
                Reopen(folder);
            }

            DeleteFolder(parent);
        }
    }

    [Fact]
    public async Task Two_stores_adding_to_one_account_at_once_never_lose_a_passkey_and_the_same_id_lands_once()
    {
        var folder = TempFolder();
        try
        {
            var stores = new[] { PlainFiles(folder), PlainFiles(folder) };
            var ann = Guid.NewGuid();
            await stores[0].WriteAsync(ann, [Stored([3, 0])], CancellationToken.None);

            // Different passkeys: both land, neither save overwrites the other's.
            await Task.WhenAll(stores.Select((store, i) => Task.Run(() => store.AddAsync(ann, Stored([3, (byte)(i + 1)]), Ship.Broker.Core.Passkeys.Passkeys.MaxPerAccount, false, CancellationToken.None))));
            Assert.Equal(3, (await stores[0].ReadAsync(ann, CancellationToken.None)).Count);

            // The same one: exactly one lands, the other is refused as one that can't be added.
            var same = Stored([3, 9]);
            var results = await Task.WhenAll(stores.Select(store => Task.Run(async () =>
            {
                try
                {
                    await store.AddAsync(ann, same, Ship.Broker.Core.Passkeys.Passkeys.MaxPerAccount, false, CancellationToken.None);
                    return true;
                }
                catch (PasskeyIdTakenException)
                {
                    return false;
                }
            })));

            Assert.Single(results, added => added);
            Assert.Single(await stores[1].ReadAsync(ann, CancellationToken.None), passkey => passkey.Id == same.Id);
            await Assert.ThrowsAsync<PasskeyIdTakenException>(() => stores[0].AddAsync(Guid.NewGuid(), same, Ship.Broker.Core.Passkeys.Passkeys.MaxPerAccount, false, CancellationToken.None));
        }
        finally
        {
            DeleteFolder(folder);
        }
    }

    [Fact]
    public async Task Adding_goes_by_the_list_as_it_is_now_and_keeps_to_the_most_an_account_may_have()
    {
        var store = new InMemoryPasskeyStore();
        var ann = Guid.NewGuid();
        for (var i = 0; i < 2; i++)
        {
            await store.AddAsync(ann, Stored([2, (byte)i]), 2, false, CancellationToken.None);
        }

        await Assert.ThrowsAsync<PasskeyIdTakenException>(() => store.AddAsync(ann, Stored([2, 9]), 2, false, CancellationToken.None));
        Assert.Equal(2, (await store.ReadAsync(ann, CancellationToken.None)).Count);
    }

    [Fact]
    public async Task A_lookup_rechecks_the_owner_without_changing_the_index_and_the_save_still_has_the_last_word()
    {
        var folder = TempFolder();
        var elsewhere = TempFolder();
        try
        {
            var (ann, bob) = (Guid.NewGuid(), Guid.NewGuid());
            var (old, replaced) = (Stored([4, 1]), Stored([4, 2]));
            var store = PlainFiles(folder);
            await store.WriteAsync(ann, [old], CancellationToken.None);
            Assert.True(await store.IsTakenAsync(old.Id, CancellationToken.None));

            // Another broker changes ann's passkey.
            await PlainFiles(elsewhere).WriteAsync(ann, [replaced], CancellationToken.None);
            File.Copy(Path.Combine(elsewhere, ann.ToString("D") + ".bin"), Path.Combine(folder, ann.ToString("D") + ".bin"), overwrite: true);

            Assert.False(await store.IsTakenAsync(old.Id, CancellationToken.None));
            await Assert.ThrowsAsync<PasskeyIdTakenException>(() => store.AddAsync(bob, replaced, Ship.Broker.Core.Passkeys.Passkeys.MaxPerAccount, false, CancellationToken.None));
            await store.AddAsync(bob, old, Ship.Broker.Core.Passkeys.Passkeys.MaxPerAccount, false, CancellationToken.None);
        }
        finally
        {
            DeleteFolder(folder);
            DeleteFolder(elsewhere);
        }
    }

    private const int Max = Ship.Broker.Core.Passkeys.Passkeys.MaxPerAccount;

    [Fact]
    public async Task Two_first_passkeys_from_password_only_sessions_at_once_land_once()
    {
        var folder = TempFolder();
        try
        {
            var stores = new[] { PlainFiles(folder), PlainFiles(folder) };
            var ann = Guid.NewGuid();

            var results = await Task.WhenAll(stores.Select((store, i) => Task.Run(async () =>
            {
                try
                {
                    await store.AddAsync(ann, Stored([5, (byte)i]), Max, requireEmpty: true, CancellationToken.None);
                    return true;
                }
                catch (PasskeyListNotEmptyException)
                {
                    return false;
                }
            })));

            Assert.Single(results, added => added);
            Assert.Single(await stores[0].ReadAsync(ann, CancellationToken.None));
            // A session that proved a second factor may add the next.
            await stores[1].AddAsync(ann, Stored([5, 9]), Max, requireEmpty: false, CancellationToken.None);
        }
        finally
        {
            DeleteFolder(folder);
        }
    }

    [Fact]
    public async Task A_sign_ins_counter_never_brings_back_a_removed_passkey_nor_drops_a_new_one()
    {
        var folder = TempFolder();
        try
        {
            var stores = new[] { PlainFiles(folder), PlainFiles(folder) };
            for (var round = 0; round < 10; round++)
            {
                var ann = Guid.NewGuid();
                var phone = Stored([6, (byte)round]);
                await stores[0].WriteAsync(ann, [phone], CancellationToken.None);

                // Removed while a sign-in records its counter.
                await Task.WhenAll(
                    Task.Run(() => stores[0].RemoveAsync(ann, phone, CancellationToken.None)),
                    Task.Run(() => stores[1].RecordUseAsync(ann, phone with { SignCount = 9 }, CancellationToken.None)));
                Assert.Empty(await stores[0].ReadAsync(ann, CancellationToken.None));
                Assert.False(await stores[1].RecordUseAsync(ann, phone with { SignCount = 10 }, CancellationToken.None));
                Assert.Empty(await stores[0].ReadAsync(ann, CancellationToken.None));

                // Added while a sign-in records its counter.
                await stores[0].WriteAsync(ann, [phone], CancellationToken.None);
                var key = Stored([7, (byte)round]);
                await Task.WhenAll(
                    Task.Run(() => stores[0].AddAsync(ann, key, Max, requireEmpty: false, CancellationToken.None)),
                    Task.Run(() => stores[1].RecordUseAsync(ann, phone with { SignCount = 9 }, CancellationToken.None)));
                var now = await stores[0].ReadAsync(ann, CancellationToken.None);
                Assert.Equal(2, now.Count);
                Assert.Equal(9u, now.Single(passkey => passkey.Id == phone.Id).SignCount);
            }
        }
        finally
        {
            DeleteFolder(folder);
        }
    }

    [Fact]
    public async Task A_file_that_cant_be_decrypted_fails_an_add_and_is_read_again_every_time()
    {
        var folder = TempFolder();
        try
        {
            var (ann, bob) = (Guid.NewGuid(), Guid.NewGuid());
            var held = Stored([8, 1]);
            await PlainFiles(folder).WriteAsync(ann, [held], CancellationToken.None);
            var broken = true;
            var store = PlainFiles(folder, path =>
                broken && path.Contains(ann.ToString("D"), StringComparison.Ordinal) ? throw new System.Security.Cryptography.CryptographicException("Can't decrypt.")
                : File.Exists(path) ? File.ReadAllBytes(path) : null);
            File.SetLastWriteTimeUtc(Path.Combine(folder, ann.ToString("D") + ".bin"), DateTime.UtcNow.AddMinutes(1));

            // A lookup skips it; an add can't know its IDs, so it fails rather than guess.
            Assert.False(await store.IsTakenAsync(held.Id, CancellationToken.None));
            var unreadable = await Assert.ThrowsAsync<PasskeyFileUnreadableException>(() => store.AddAsync(bob, held, Max, requireEmpty: false, CancellationToken.None));
            Assert.Equal(ann, unreadable.Owner);
            // The file is named, for the log, at every level.
            Assert.Contains(ann.ToString("D") + ".bin", unreadable.File, StringComparison.Ordinal);
            Assert.Contains(ann.ToString("D") + ".bin", unreadable.InnerException!.Message, StringComparison.Ordinal);
            var own = await Assert.ThrowsAsync<System.Security.Cryptography.CryptographicException>(() => store.ReadAsync(ann, CancellationToken.None));
            Assert.Contains(ann.ToString("D") + ".bin", own.Message, StringComparison.Ordinal);

            // Once it can be read, the very next check sees it: nothing was kept from the failed read.
            broken = false;
            await Assert.ThrowsAsync<PasskeyIdTakenException>(() => store.AddAsync(bob, held, Max, requireEmpty: false, CancellationToken.None));
            Assert.True(await store.IsTakenAsync(held.Id, CancellationToken.None));
        }
        finally
        {
            DeleteFolder(folder);
        }
    }

    [Fact]
    public async Task A_cancelled_save_saves_nothing()
    {
        var folder = TempFolder();
        try
        {
            var store = PlainFiles(folder);
            using var cancelled = new CancellationTokenSource();
            await cancelled.CancelAsync();

            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => store.WriteAsync(Guid.NewGuid(), [Stored([4])], cancelled.Token));

            Assert.False(await store.IsTakenAsync(Stored([4]).Id, CancellationToken.None));
        }
        finally
        {
            DeleteFolder(folder);
        }
    }

    [Fact]
    public async Task A_lookup_that_cant_be_answered_is_unavailable_and_logged_not_refused()
    {
        _store.FailLookups = true;
        var session = await Broker.SignInAsync(_time);

        var response = await CompleteAsync(session, SoftwareAuthenticator.Register(await BeginAsync(session), Origin));

        Assert.Equal(PasskeyErrorCodes.Unavailable, response.ErrorCode);
        Assert.Empty(await _store.ReadAsync(JordanId, CancellationToken.None));
        Assert.DoesNotContain(_logs.GetSnapshot(), record => record.Id.Id == 7802);
        Assert.Contains(_logs.GetSnapshot(), record => record.Level == Microsoft.Extensions.Logging.LogLevel.Error);
        // Logged as the store-wide check failing on that file, not as this account's passkeys, and with no reset to do.
        var failed = Assert.Single(_logs.GetSnapshot(), record => record.Id.Id == 7803);
        Assert.Contains("the check that no one else has this credential ID", failed.Message, StringComparison.Ordinal);
        Assert.Contains(LookupStore.LookupFile, failed.Message, StringComparison.Ordinal);
        Assert.DoesNotContain("reset", failed.Message, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task Invalid_content_names_its_file()
    {
        var folder = TempFolder();
        try
        {
            var ann = Guid.NewGuid();
            Directory.CreateDirectory(folder);
            await File.WriteAllTextAsync(Path.Combine(folder, ann.ToString("D") + ".bin"), "{ not json", CancellationToken.None);

            var invalid = await Assert.ThrowsAsync<InvalidDataException>(() => PlainFiles(folder).ReadAsync(ann, CancellationToken.None));
            Assert.Contains(ann.ToString("D") + ".bin", invalid.Message, StringComparison.Ordinal);
            var unreadable = await Assert.ThrowsAsync<PasskeyFileUnreadableException>(() =>
                PlainFiles(folder).AddAsync(Guid.NewGuid(), Stored([4, 4]), Max, requireEmpty: false, CancellationToken.None));
            Assert.Equal(ann, unreadable.Owner);
        }
        finally
        {
            DeleteFolder(folder);
        }
    }

    [Fact]
    public async Task The_lock_is_inside_the_folder_which_the_host_makes_first_and_a_reset_makes_nothing()
    {
        var parent = TempFolder();
        var folder = Path.Combine(parent, "data", "passkeys");
        try
        {
            var made = 0;
            var store = new FilePasskeyStore(folder, path => File.Exists(path) ? File.ReadAllBytes(path) : null,
                (path, bytes) => File.WriteAllBytes(path, bytes), () =>
                {
                    made++;
                    Directory.CreateDirectory(folder);
                });

            await store.WriteAsync(Guid.NewGuid(), [], CancellationToken.None);
            await store.RemoveAsync(Guid.NewGuid(), Stored([8, 8]), CancellationToken.None);
            Assert.Equal(0, made);
            Assert.False(Directory.Exists(folder));

            await store.AddAsync(Guid.NewGuid(), Stored([8, 8]), Max, requireEmpty: false, CancellationToken.None);
            Assert.Equal(1, made);
            Assert.True(File.Exists(Path.Combine(folder, FilePasskeyStore.LockName)));
            Assert.False(File.Exists(folder + ".lock"));
        }
        finally
        {
            DeleteFolder(parent);
        }
    }

    [Fact]
    public async Task Without_a_folder_a_reset_removal_or_counter_touches_no_file_even_if_the_folder_appears_later()
    {
        var parent = TempFolder();
        var folder = Path.Combine(parent, "passkeys");
        try
        {
            var (loads, saves) = (0, 0);
            var ann = Guid.NewGuid();
            var phone = Stored([8, 9]);
            var store = new FilePasskeyStore(folder, path =>
            {
                loads++;
                return File.Exists(path) ? File.ReadAllBytes(path) : null;
            }, (path, bytes) =>
            {
                saves++;
                File.WriteAllBytes(path, bytes);
            });
            Directory.CreateDirectory(parent);

            await store.WriteAsync(ann, [], CancellationToken.None);
            Assert.Empty(await store.RemoveAsync(ann, phone, CancellationToken.None));
            Assert.False(await store.RecordUseAsync(ann, phone with { SignCount = 4 }, CancellationToken.None));
            Assert.Equal((0, 0), (loads, saves));
            Assert.False(Directory.Exists(folder));

            // Another broker makes the folder and adds the passkey: the same calls now lock, read and save as usual.
            await PlainFiles(folder).WriteAsync(ann, [phone], CancellationToken.None);
            Assert.True(await store.RecordUseAsync(ann, phone with { SignCount = 4 }, CancellationToken.None));
            Assert.Equal(4u, Assert.Single(await PlainFiles(folder).ReadAsync(ann, CancellationToken.None)).SignCount);
            Assert.Equal(1, saves);
        }
        finally
        {
            DeleteFolder(parent);
        }
    }

    [Fact]
    public async Task A_direct_ldap_key_that_cant_be_found_fails_the_add_instead_of_passing_for_no_file()
    {
        var folder = TempFolder();
        try
        {
            var keyMissing = false;
            var services = new ServiceCollection();
            Ship.Ldap.DirectLdapServices.AddDirectLdapPasskeyFiles(services, folder, bytes => bytes,
                bytes => keyMissing ? throw new FileNotFoundException("master.key is missing.") : bytes);
            using var provider = services.BuildServiceProvider();
            var store = provider.GetRequiredService<IPasskeyStore>();
            var (ann, bob) = (Guid.NewGuid(), Guid.NewGuid());
            var held = Stored([5, 9]);
            await store.WriteAsync(ann, [held], CancellationToken.None);

            keyMissing = true;

            // Every way in fails rather than taking ann's file for none (which would let bob register her credential ID).
            await Assert.ThrowsAnyAsync<IOException>(() => store.ReadAsync(ann, CancellationToken.None));
            await Assert.ThrowsAsync<PasskeyLookupException>(() => store.AddAsync(bob, held, Max, requireEmpty: false, CancellationToken.None));
            await Assert.ThrowsAsync<PasskeyLookupException>(() => store.AddAsync(bob, Stored([5, 8]), Max, requireEmpty: false, CancellationToken.None));
            keyMissing = false;
            Assert.Empty(await store.ReadAsync(bob, CancellationToken.None));
        }
        finally
        {
            DeleteFolder(folder);
        }
    }

    public static TheoryData<string> Stores => ["memory", "files"];

    private static IPasskeyStore StoreFor(string kind, string folder) => kind == "memory" ? new InMemoryPasskeyStore() : PlainFiles(folder);

    [Theory]
    [MemberData(nameof(Stores))]
    public async Task A_remove_takes_only_the_passkey_that_was_checked_not_one_added_again_under_its_id(string kind)
    {
        var folder = TempFolder();
        try
        {
            var store = StoreFor(kind, folder);
            var ann = Guid.NewGuid();
            var checkedOne = Stored([6, 1]);
            var again = checkedOne with { PublicKey = [9, 9, 9], AddedWithSecondFactor = true };
            await store.WriteAsync(ann, [again], CancellationToken.None);

            await Assert.ThrowsAsync<PasskeyChangedException>(() => store.RemoveAsync(ann, checkedOne, CancellationToken.None));
            Assert.Equal(again.PublicKey, Assert.Single(await store.ReadAsync(ann, CancellationToken.None)).PublicKey);

            // Same ID and key, but now one that counts at sign-in (or for another site): not the one checked either.
            var marked = again with { AddedWithSecondFactor = false };
            await Assert.ThrowsAsync<PasskeyChangedException>(() => store.RemoveAsync(ann, marked, CancellationToken.None));
            await Assert.ThrowsAsync<PasskeyChangedException>(() => store.RemoveAsync(ann, again with { SiteId = "other.example.com" }, CancellationToken.None));
            Assert.Single(await store.ReadAsync(ann, CancellationToken.None));

            // Registered again with the very same ID, key, site and mark: its own time added tells it apart.
            var reRegistered = again with { CreatedAt = again.CreatedAt.AddMinutes(5) };
            await store.WriteAsync(ann, [reRegistered], CancellationToken.None);
            await Assert.ThrowsAsync<PasskeyChangedException>(() => store.RemoveAsync(ann, again, CancellationToken.None));
            Assert.False(await store.RecordUseAsync(ann, again with { SignCount = 3 }, CancellationToken.None));
            Assert.Equal(0u, Assert.Single(await store.ReadAsync(ann, CancellationToken.None)).SignCount);
            again = reRegistered;

            // The one that was checked goes; already gone is fine.
            Assert.Empty(await store.RemoveAsync(ann, again, CancellationToken.None));
            Assert.Empty(await store.RemoveAsync(ann, again, CancellationToken.None));
        }
        finally
        {
            DeleteFolder(folder);
        }
    }

    [Theory]
    [MemberData(nameof(Stores))]
    public async Task Sign_ins_recorded_out_of_order_never_lower_the_counter_or_the_last_use(string kind)
    {
        var folder = TempFolder();
        try
        {
            var store = StoreFor(kind, folder);
            var ann = Guid.NewGuid();
            var phone = Stored([6, 2]);
            await store.WriteAsync(ann, [phone], CancellationToken.None);
            var (earlier, later) = (DateTimeOffset.UnixEpoch.AddDays(1), DateTimeOffset.UnixEpoch.AddDays(2));

            Assert.True(await store.RecordUseAsync(ann, phone with { SignCount = 9, BackedUp = false, LastUsedAt = later }, CancellationToken.None));
            Assert.True(await store.RecordUseAsync(ann, phone with { SignCount = 5, BackedUp = true, LastUsedAt = earlier }, CancellationToken.None));

            var stored = Assert.Single(await store.ReadAsync(ann, CancellationToken.None));
            Assert.Equal(9u, stored.SignCount);
            Assert.Equal(later, stored.LastUsedAt);
            Assert.False(stored.BackedUp);
        }
        finally
        {
            DeleteFolder(folder);
        }
    }

    [Theory]
    [MemberData(nameof(Stores))]
    public async Task A_late_sign_in_after_the_passkey_was_added_again_changes_nothing(string kind)
    {
        var folder = TempFolder();
        try
        {
            var store = StoreFor(kind, folder);
            var ann = Guid.NewGuid();
            var old = Stored([6, 3]);
            await store.WriteAsync(ann, [old], CancellationToken.None);
            var used = old with { SignCount = 10, LastUsedAt = DateTimeOffset.UnixEpoch.AddDays(1) };

            // Removed and added again with a new key before the sign-in that checked the old one was saved.
            await store.RemoveAsync(ann, old, CancellationToken.None);
            var again = old with { PublicKey = [7, 7, 7], Name = "New" };
            await store.AddAsync(ann, again, Max, requireEmpty: false, CancellationToken.None);

            Assert.False(await store.RecordUseAsync(ann, used, CancellationToken.None));
            var stored = Assert.Single(await store.ReadAsync(ann, CancellationToken.None));
            Assert.Equal("New", stored.Name);
            Assert.Equal(again.PublicKey, stored.PublicKey);
            Assert.Equal(0u, stored.SignCount);
        }
        finally
        {
            DeleteFolder(folder);
        }
    }

    [Theory]
    [MemberData(nameof(Stores))]
    public async Task The_same_passkey_again_is_a_duplicate_even_when_only_a_first_may_be_added(string kind)
    {
        var folder = TempFolder();
        try
        {
            var store = StoreFor(kind, folder);
            var ann = Guid.NewGuid();
            var phone = Stored([6, 4]);
            await store.AddAsync(ann, phone, Max, requireEmpty: true, CancellationToken.None);

            await Assert.ThrowsAsync<PasskeyIdTakenException>(() => store.AddAsync(ann, phone, Max, requireEmpty: true, CancellationToken.None));
            await Assert.ThrowsAsync<PasskeyListNotEmptyException>(() => store.AddAsync(ann, Stored([6, 5]), Max, requireEmpty: true, CancellationToken.None));
        }
        finally
        {
            DeleteFolder(folder);
        }
    }

    [Fact]
    public async Task The_same_answer_twice_past_the_lookup_is_not_accepted_rather_than_asking_for_a_second_factor()
    {
        _store.LookupsMiss = true;
        var session = await Broker.SignInAsync(_time);
        var elsewhere = await SendAsync(BrokerOperations.SignInWithPassword,
            new PasswordSignInRequest("jordan.langley", FakeDirectory.Password, "another-browser-session"));
        var other = new SessionRequest(elsewhere.PayloadAs<SignInResult>()!.Ticket, "another-browser-session");
        var id = System.Security.Cryptography.RandomNumberGenerator.GetBytes(32);
        var (firstOptions, secondOptions) = (await BeginAsync(session), await BeginAsync(other));
        Assert.True((await CompleteAsync(session, SoftwareAuthenticator.Register(firstOptions, Origin, credentialId: id))).Success);

        var again = await CompleteAsync(other, SoftwareAuthenticator.Register(secondOptions, Origin, credentialId: id));

        Assert.Equal(PasskeyErrorCodes.NotAccepted, again.ErrorCode);
        Assert.Single(await _store.ReadAsync(JordanId, CancellationToken.None));
    }

    [Fact]
    public async Task An_add_that_fails_on_another_accounts_file_names_that_account_not_the_one_adding()
    {
        var owner = Guid.NewGuid();
        _store.UnreadableOwner = owner;
        var session = await Broker.SignInAsync(_time);

        var response = await CompleteAsync(session, SoftwareAuthenticator.Register(await BeginAsync(session), Origin));

        Assert.Equal(PasskeyErrorCodes.Unavailable, response.ErrorCode);
        var named = Assert.Single(_logs.GetSnapshot(), record => record.Id.Id == 7811);
        Assert.Equal(Microsoft.Extensions.Logging.LogLevel.Error, named.Level);
        Assert.Contains(owner.ToString("D"), named.Message, StringComparison.Ordinal);
        Assert.DoesNotContain(JordanId.ToString("D"), named.Message, StringComparison.Ordinal);
        var failed = Assert.Single(_logs.GetSnapshot(), record => record.Id.Id == 7803);
        Assert.Contains("another account", failed.Message, StringComparison.Ordinal);
        Assert.Contains(owner.ToString("D"), failed.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task An_owner_saving_their_own_passkeys_again_is_never_refused()
    {
        var store = new InMemoryPasskeyStore();
        var ann = Guid.NewGuid();
        var passkey = Stored([1, 2, 3, 4]);
        await store.WriteAsync(ann, [passkey], CancellationToken.None);

        await store.WriteAsync(ann, [passkey with { SignCount = 5 }], CancellationToken.None);

        Assert.Equal(5u, Assert.Single(await store.ReadAsync(ann, CancellationToken.None)).SignCount);
    }

    [Fact]
    public async Task A_challenge_works_once_only_for_its_session_and_only_for_a_few_minutes()
    {
        var session = await Broker.SignInAsync(_time);
        var elsewhere = await SendAsync(BrokerOperations.SignInWithPassword,
            new PasswordSignInRequest("jordan.langley", FakeDirectory.Password, "another-browser-session"));
        var other = new SessionRequest(elsewhere.PayloadAs<SignInResult>()!.Ticket, "another-browser-session");

        var answer = SoftwareAuthenticator.Register(await BeginAsync(session), Origin);
        Assert.Equal(PasskeyErrorCodes.NotAccepted, (await CompleteAsync(other, answer)).ErrorCode);

        Assert.True((await CompleteAsync(session, answer)).Success);
        Assert.Equal(PasskeyErrorCodes.NotAccepted, (await CompleteAsync(session, answer)).ErrorCode);

        // With no second factor, another can only be started once this one is gone.
        var id = Assert.Single((await MineAsync(session)).Items).Id;
        await SendAsync(PasskeyOperations.Remove, new PasskeyRemoveRequest(session, id));
        var late = SoftwareAuthenticator.Register(await BeginAsync(session), Origin);
        _time.Advance(PendingPasskeys.Lifetime + TimeSpan.FromSeconds(1));
        Assert.Equal(PasskeyErrorCodes.NotAccepted, (await CompleteAsync(session, late)).ErrorCode);
        Assert.Empty((await MineAsync(session)).Items);
    }

    [Fact]
    public async Task Adding_one_asks_once_however_long_the_browser_takes_and_the_next_one_asks_again()
    {
        var session = await Broker.SignInAsync(_time);
        // Started late in the sign-in's five minutes, finished well after them (a phone's QR code, say).
        _time.Advance(TimeSpan.FromMinutes(4));
        var answer = SoftwareAuthenticator.Register(await BeginAsync(session), Origin);
        _time.Advance(PendingPasskeys.Lifetime - TimeSpan.FromSeconds(1));

        var added = await CompleteAsync(session, answer);

        Assert.True(added.Success, added.ErrorMessage);
        // The add is over: under Every time, the next change (once the grace for one save is past) asks.
        _time.Advance(TimeSpan.FromSeconds(61));
        var id = Assert.Single((await MineAsync(session)).Items).Id;
        Assert.Equal(PasskeyErrorCodes.ReauthenticationRequired, (await SendAsync(PasskeyOperations.Remove, new PasskeyRemoveRequest(session, id))).ErrorCode);
        Assert.Equal(PasskeyErrorCodes.ReauthenticationRequired, (await SendAsync(PasskeyOperations.BeginAdd, session)).ErrorCode);
    }

    [Fact]
    public async Task With_an_authenticator_adding_needs_a_session_that_entered_a_code()
    {
        var files = new FakeAuthenticatorFiles();
        _policy["Authenticator:Enabled"] = "true";
        _broker = TestBroker.Create(_directory, _time, policy: _policy, logs: _logs, services: services =>
        {
            services.AddSingleton<IPasskeyStore>(_store);
            services.AddSingleton<IAuthenticatorStore>(files);
            services.AddSingleton<IAuthenticatorKey>(new FixedAuthenticatorKey(7));
        });
        // Signed in before there was an authenticator, so no code was asked for.
        var passwordOnly = await Broker.SignInAsync(_time);
        var setup = (await SendAsync(AuthenticatorOperations.BeginSetup, passwordOnly)).PayloadAs<AuthenticatorSetup>()!;
        var secret = Base32.Decode(setup.Secret)!;
        var saved = await SendAsync(AuthenticatorOperations.ConfirmSetup,
            new AuthenticatorConfirmRequest(passwordOnly, Totp.Compute(secret, Totp.StepAt(_time.GetUtcNow()))));
        Assert.True(saved.Success, saved.ErrorMessage);
        _time.Advance(TimeSpan.FromSeconds(Totp.PeriodSeconds));

        var refused = await SendAsync(PasskeyOperations.BeginAdd, passwordOnly);

        Assert.Equal(PasskeyErrorCodes.SecondFactorRequired, refused.ErrorCode);
        Assert.Contains("authenticator app", refused.ErrorMessage, StringComparison.Ordinal);

        var challenge = (await SendAsync(BrokerOperations.SignInWithPassword,
            new PasswordSignInRequest("jordan.langley", FakeDirectory.Password, TestBroker.PortalSession))).PayloadAs<SignInResult>()!.SecondFactor!;
        var finished = await SendAsync(AuthenticatorOperations.SignInVerify, new AuthenticatorSignInRequest(
            challenge.Token, TestBroker.PortalSession, Totp.Compute(secret, Totp.StepAt(_time.GetUtcNow()))));
        var withCode = new SessionRequest(finished.PayloadAs<SignInResult>()!.Ticket, TestBroker.PortalSession);
        var added = await CompleteAsync(withCode, SoftwareAuthenticator.Register(await BeginAsync(withCode), Origin));

        Assert.True(added.Success, added.ErrorMessage);
        var stored = Assert.Single(await _store.ReadAsync(JordanId, TestContext.Current.CancellationToken));
        Assert.True(stored.AddedWithSecondFactor);
        Assert.Contains("mfa", stored.AddedAmr);
    }

    [Fact]
    public async Task With_no_second_factor_only_the_first_passkey_can_be_added()
    {
        var session = await Broker.SignInAsync(_time);
        var elsewhere = await SendAsync(BrokerOperations.SignInWithPassword,
            new PasswordSignInRequest("jordan.langley", FakeDirectory.Password, "another-browser-session"));
        var other = new SessionRequest(elsewhere.PayloadAs<SignInResult>()!.Ticket, "another-browser-session");
        // Both windows start while there's no passkey.
        var first = SoftwareAuthenticator.Register(await BeginAsync(session), Origin);
        var second = SoftwareAuthenticator.Register(await BeginAsync(other), Origin);

        Assert.True((await CompleteAsync(session, first)).Success);
        var late = await CompleteAsync(other, second);
        var again = await SendAsync(PasskeyOperations.BeginAdd, session);

        Assert.Equal(PasskeyErrorCodes.SecondFactorRequired, late.ErrorCode);
        Assert.Equal(PasskeyErrorCodes.SecondFactorRequired, again.ErrorCode);
        var stored = Assert.Single(await _store.ReadAsync(JordanId, TestContext.Current.CancellationToken));
        Assert.False(stored.AddedWithSecondFactor);
        Assert.Equal(["pwd"], stored.AddedAmr);
    }

    [Fact]
    public async Task Changes_need_a_recent_sign_in_and_reading_doesnt()
    {
        var session = await Broker.SignInAsync(_time);
        var added = await CompleteAsync(session, SoftwareAuthenticator.Register(await BeginAsync(session), Origin));
        var id = Assert.Single(added.PayloadAs<PasskeyStatus>()!.Items).Id;
        _time.Advance(TimeSpan.FromMinutes(16));

        var mine = await MineAsync(session);

        Assert.Null(mine.ChangesAllowedUntil);
        Assert.Single(mine.Items);
        Assert.Equal(PasskeyErrorCodes.ReauthenticationRequired, (await SendAsync(PasskeyOperations.BeginAdd, session)).ErrorCode);
        Assert.Equal(PasskeyErrorCodes.ReauthenticationRequired,
            (await SendAsync(PasskeyOperations.Remove, new PasskeyRemoveRequest(session, id))).ErrorCode);
    }

    [Fact]
    public async Task Passkeys_are_kept_by_objectGUID_so_an_account_without_one_gets_none()
    {
        _directory.Replace(FakeDirectory.Jordan with { ObjectGuid = null });
        var session = await Broker.SignInAsync(_time);

        Assert.Equal(PasskeyErrorCodes.Unavailable, (await SendAsync(PasskeyOperations.BeginAdd, session)).ErrorCode);
    }

    [Theory]
    [InlineData("false", Origin)]
    [InlineData("true", "")]
    [InlineData("true", "http://id.example.com")]
    public async Task Off_or_without_a_usable_address_nothing_can_be_added(string enabled, string address)
    {
        _policy["Passkeys:Enabled"] = enabled;
        _policy["Passkeys:SiteAddress"] = address;
        var session = await Broker.SignInAsync(_time);

        Assert.False((await MineAsync(session)).Enabled);
        Assert.Equal(PasskeyErrorCodes.Disabled, (await SendAsync(PasskeyOperations.BeginAdd, session)).ErrorCode);
    }

    [Theory]
    [InlineData("https://id.example.com", "id.example.com", "https://id.example.com")]
    [InlineData("https://ID.Example.com:8443/", "id.example.com", "https://id.example.com:8443")]
    [InlineData("http://localhost:5442", "localhost", "http://localhost:5442")]
    [InlineData("http://id.example.com", null, null)]
    [InlineData("https://192.0.2.10", null, null)]
    [InlineData("https://[2001:db8::1]", null, null)]
    [InlineData("https://id.example.com/ship", null, null)]
    [InlineData("https://user@id.example.com", null, null)]
    [InlineData("id.example.com", null, null)]
    public void Only_an_https_host_name_can_be_a_passkey_site(string address, string? id, string? origin)
    {
        var site = PasskeySite.TryParse(address);

        Assert.Equal((id, origin), (site?.Id, site?.Origin));
    }

    [Theory]
    [InlineData(PasskeyAttestation.None, false, "swk")]
    [InlineData(PasskeyAttestation.Unverified, false, "swk")]
    [InlineData(PasskeyAttestation.Software, false, "swk")]
    [InlineData(PasskeyAttestation.Hardware, false, "hwk")]
    [InlineData(PasskeyAttestation.Hardware, true, "swk")]
    public void Only_a_proven_hardware_key_that_cant_sync_is_hwk(PasskeyAttestation attestation, bool backupEligible, string amr) =>
        Assert.Equal(amr, new Passkey("a", [1], 0, backupEligible, false, attestation, Guid.Empty, [], "Key", "id.example.com", default).Amr);

    [Fact]
    public async Task A_stored_file_is_read_only_for_the_person_it_was_written_for()
    {
        var folder = Directory.CreateTempSubdirectory("ship-passkeys-").FullName;
        try
        {
            var store = new FilePasskeyStore(folder, path => File.Exists(path) ? File.ReadAllBytes(path) : null, File.WriteAllBytes);
            var (jordan, sam) = (Guid.NewGuid(), Guid.NewGuid());
            var passkey = new Passkey("abc", [1, 2], 3, true, true, PasskeyAttestation.None, Guid.Empty, ["internal"], "Phone", "id.example.com", _time.GetUtcNow());
            await store.WriteAsync(jordan, [passkey], TestContext.Current.CancellationToken);

            var read = Assert.Single(await store.ReadAsync(jordan, TestContext.Current.CancellationToken));
            Assert.Equal((passkey.Id, passkey.SignCount, passkey.BackupEligible, passkey.Name), (read.Id, read.SignCount, read.BackupEligible, read.Name));

            File.Copy(Path.Combine(folder, $"{jordan}.bin"), Path.Combine(folder, $"{sam}.bin"));
            await Assert.ThrowsAsync<InvalidDataException>(() => store.ReadAsync(sam, TestContext.Current.CancellationToken));

            await store.WriteAsync(jordan, [], TestContext.Current.CancellationToken);
            Assert.Empty(await store.ReadAsync(jordan, TestContext.Current.CancellationToken));
        }
        finally
        {
            Directory.Delete(folder, recursive: true);
        }
    }

    // It moves into the shared identity module later.
    [Fact]
    public void The_core_uses_nothing_of_SHIP() =>
        Assert.DoesNotContain(typeof(Passkey).Assembly.GetReferencedAssemblies(), name => name.Name!.StartsWith("Ship.", StringComparison.Ordinal));

    // The in-memory store, whose lookups can be made to fail as a locked file would.
    // Root may list any folder, so a folder closed with chmod proves nothing there.
    private static void SkipWhenRoot() =>
        Assert.SkipWhen(!OperatingSystem.IsWindows() && Environment.UserName == "root", "Root can read a folder whatever its mode.");

    [System.Runtime.Versioning.UnsupportedOSPlatform("windows")]
    private static void Reopen(string folder) =>
        File.SetUnixFileMode(folder, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);

    private sealed class LookupStore : IPasskeyStore
    {
        private readonly InMemoryPasskeyStore _inner = new();

        public bool FailLookups { get; set; }

        public const string LookupFile = "passkeys/00000000-0000-0000-0000-0000000000aa.bin";

        // Another account whose stored passkeys can't be read, so every add fails on it.
        public Guid? UnreadableOwner { get; set; }

        // A lookup that says "free" for everything, as when two windows both passed it before either saved.
        public bool LookupsMiss { get; set; }

        public Task<IReadOnlyList<Passkey>> ReadAsync(Guid user, CancellationToken cancellationToken) => _inner.ReadAsync(user, cancellationToken);

        public Task WriteAsync(Guid user, IReadOnlyList<Passkey> passkeys, CancellationToken cancellationToken) => _inner.WriteAsync(user, passkeys, cancellationToken);

        public Task<IReadOnlyList<Passkey>> AddAsync(Guid user, Passkey passkey, int maxPerAccount, bool requireEmpty, CancellationToken cancellationToken) =>
            UnreadableOwner is { } owner ? throw new PasskeyFileUnreadableException(owner, $"passkeys/{owner:D}.bin", new System.Security.Cryptography.CryptographicException("Can't decrypt."))
            : _inner.AddAsync(user, passkey, maxPerAccount, requireEmpty, cancellationToken);

        public Task<IReadOnlyList<Passkey>> RemoveAsync(Guid user, Passkey checkedOne, CancellationToken cancellationToken) =>
            _inner.RemoveAsync(user, checkedOne, cancellationToken);

        public Task<bool> RecordUseAsync(Guid user, Passkey used, CancellationToken cancellationToken) => _inner.RecordUseAsync(user, used, cancellationToken);

        public Task<bool> IsTakenAsync(string credentialId, CancellationToken cancellationToken) =>
            FailLookups ? throw new PasskeyLookupException(LookupFile, new IOException("The file is in use."), isFolder: false)
            : LookupsMiss ? Task.FromResult(false)
            : _inner.IsTakenAsync(credentialId, cancellationToken);
    }
}
