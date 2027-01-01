using System.Buffers.Text;
using System.Text.Json;
using Fido2NetLib;
using Fido2NetLib.Objects;

namespace Ship.WebAuthn;

/// <summary>A registration the server started: what to give the browser, and keep for checking its answer.</summary>
public sealed record PasskeyRegistrationStart(string OptionsJson);

/// <summary>The browser's answer didn't check out. The message is for the log, not the person.</summary>
public sealed class PasskeyException : Exception
{
    public PasskeyException(string message)
        : base(message)
    {
    }

    public PasskeyException(string message, Exception inner)
        : base(message, inner)
    {
    }

    public PasskeyException()
    {
    }
}

/// <summary>
/// Making a passkey. The authenticator must check who's holding it (a PIN or biometric). No attestation is asked for, so
/// every passkey made here counts as a software key.
/// </summary>
public static class PasskeyRegistration
{
    public const int MaxResponseLength = 64 * 1024;

    internal static Fido2 For(PasskeySite site, string siteName) => new(new Fido2Configuration
    {
        RPID = site.Id,
        RPName = siteName,
        Origins = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { site.Origin },
    });

    /// <param name="userHandle">Identifies the person to the authenticator; not their name.</param>
    /// <param name="existing">Their passkeys, so the same authenticator isn't added twice.</param>
    public static PasskeyRegistrationStart Begin(PasskeySite site, string siteName, Guid userHandle, string userName, string displayName, IReadOnlyList<Passkey> existing)
    {
        ArgumentNullException.ThrowIfNull(site);
        ArgumentNullException.ThrowIfNull(existing);
        var options = For(site, siteName).RequestNewCredential(new RequestNewCredentialParams
        {
            User = new Fido2User { Id = userHandle.ToByteArray(), Name = userName, DisplayName = displayName },
            ExcludeCredentials = [.. existing.Where(passkey => passkey.SiteId == site.Id)
                .Select(passkey => new PublicKeyCredentialDescriptor(Base64Url.DecodeFromChars(passkey.Id)))],
            AuthenticatorSelection = new AuthenticatorSelection
            {
                ResidentKey = ResidentKeyRequirement.Preferred,
                UserVerification = UserVerificationRequirement.Required,
            },
            AttestationPreference = AttestationConveyancePreference.None,
        });
        return new PasskeyRegistrationStart(options.ToJson());
    }

    /// <summary>Checks the browser's answer against what was asked for.</summary>
    /// <param name="isTaken">Whether anyone already has a passkey with this credential ID (<see cref="IPasskeyStore.IsTakenAsync"/>).</param>
    /// <exception cref="PasskeyException">It doesn't check out, or its credential ID is already registered.</exception>
    public static async Task<Passkey> CompleteAsync(
        PasskeySite site, string siteName, PasskeyRegistrationStart start, string responseJson, string name, DateTimeOffset now,
        Func<string, CancellationToken, Task<bool>> isTaken, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(isTaken);
        ArgumentNullException.ThrowIfNull(site);
        ArgumentNullException.ThrowIfNull(start);
        ArgumentNullException.ThrowIfNull(responseJson);
        if (responseJson.Length > MaxResponseLength)
        {
            throw new PasskeyException("The answer is too large.");
        }

        RegisteredPublicKeyCredential credential;
        try
        {
            var response = JsonSerializer.Deserialize<AuthenticatorAttestationRawResponse>(responseJson)
                           ?? throw new PasskeyException("The answer is empty.");
            credential = await For(site, siteName).MakeNewCredentialAsync(new MakeNewCredentialParams
            {
                AttestationResponse = response,
                OriginalOptions = CredentialCreateOptions.FromJson(start.OptionsJson),
                // Across every account, not only this one's: the store also refuses it on save, in case two arrive at once.
                IsCredentialIdUniqueToUserCallback = async (args, token) => !await isTaken(Base64Url.EncodeToString(args.CredentialId), token),
            }, cancellationToken);
        }
#pragma warning disable CA1031 // The library throws many kinds of exception for a bad answer; each means the same: not accepted.
        catch (Exception ex) when (ex is not (PasskeyException or OperationCanceledException))
#pragma warning restore CA1031
        {
            throw new PasskeyException("The answer didn't check out.", ex);
        }

        return new Passkey(
            Base64Url.EncodeToString(credential.Id),
            credential.PublicKey,
            credential.SignCount,
            credential.IsBackupEligible,
            credential.IsBackedUp,
            PasskeyAttestation.None,
            credential.AaGuid,
            [.. (credential.Transports ?? []).Select(transport => transport.ToString())],
            name,
            site.Id,
            now);
    }
}
