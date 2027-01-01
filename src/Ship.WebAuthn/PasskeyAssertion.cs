using System.Buffers.Text;
using System.Text.Json;
using Fido2NetLib;
using Fido2NetLib.Objects;

namespace Ship.WebAuthn;

/// <summary>A sign-in with a passkey the server started: what to give the browser, and keep for checking its answer.</summary>
public sealed record PasskeyAssertionStart(string OptionsJson);

/// <summary>A passkey's answer that checked out: which one, and what to store about it now.</summary>
/// <param name="Passkey">The stored passkey that answered, with its counter, backup state and last use brought up to date.</param>
public sealed record PasskeyAssertionResult(Passkey Passkey);

/// <summary>
/// Using a passkey. Only the passkeys given may answer, and the authenticator must check who's holding it (a PIN or
/// biometric), so a passkey that checks out proves something the person has and something they are or know.
/// </summary>
public static class PasskeyAssertion
{
    /// <param name="allowed">The passkeys that may answer; only those made for <paramref name="site"/> are offered.</param>
    public static PasskeyAssertionStart Begin(PasskeySite site, IReadOnlyList<Passkey> allowed)
    {
        ArgumentNullException.ThrowIfNull(site);
        ArgumentNullException.ThrowIfNull(allowed);
        var options = PasskeyRegistration.For(site, "SHIP").GetAssertionOptions(new GetAssertionOptionsParams
        {
            AllowedCredentials = [.. allowed.Where(passkey => passkey.SiteId == site.Id)
                .Select(passkey => new PublicKeyCredentialDescriptor(Base64Url.DecodeFromChars(passkey.Id)))],
            UserVerification = UserVerificationRequirement.Required,
        });
        return new PasskeyAssertionStart(options.ToJson());
    }

    /// <summary>Checks the browser's answer against what was asked for and the stored public key.</summary>
    /// <param name="userHandle">The person's ID as it was given when the passkey was made; an answer naming another is refused.</param>
    /// <exception cref="PasskeyException">It doesn't check out.</exception>
    public static async Task<PasskeyAssertionResult> CompleteAsync(
        PasskeySite site, PasskeyAssertionStart start, string responseJson, Guid userHandle, IReadOnlyList<Passkey> allowed, DateTimeOffset now,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(site);
        ArgumentNullException.ThrowIfNull(start);
        ArgumentNullException.ThrowIfNull(responseJson);
        ArgumentNullException.ThrowIfNull(allowed);
        if (responseJson.Length > PasskeyRegistration.MaxResponseLength)
        {
            throw new PasskeyException("The answer is too large.");
        }

        AuthenticatorAssertionRawResponse response;
        try
        {
            response = JsonSerializer.Deserialize<AuthenticatorAssertionRawResponse>(responseJson) ?? throw new PasskeyException("The answer is empty.");
        }
        catch (JsonException ex)
        {
            throw new PasskeyException("The answer isn't JSON.", ex);
        }

        // Only a passkey of this person, made for this site and offered for this sign-in, may answer.
        var options = AssertionOptions.FromJson(start.OptionsJson);
        var passkey = allowed.FirstOrDefault(candidate => candidate.SiteId == site.Id && string.Equals(candidate.Id, response.Id, StringComparison.Ordinal))
                      ?? throw new PasskeyException("The answer is from a passkey that wasn't asked for.");
        var handle = userHandle.ToByteArray();
        VerifyAssertionResult result;
        try
        {
            result = await PasskeyRegistration.For(site, "SHIP").MakeAssertionAsync(new MakeAssertionParams
            {
                AssertionResponse = response,
                OriginalOptions = options,
                StoredPublicKey = passkey.PublicKey,
                StoredSignatureCounter = passkey.SignCount,
                // A passkey made here names the person's ID; an answer naming someone else's is refused.
                IsUserHandleOwnerOfCredentialIdCallback = (owner, _) => Task.FromResult(owner.UserHandle is not { Length: > 0 } given || given.AsSpan().SequenceEqual(handle)),
            }, cancellationToken);
        }
#pragma warning disable CA1031 // The library throws many kinds of exception for a bad answer; each means the same: not accepted.
        catch (Exception ex) when (ex is not (PasskeyException or OperationCanceledException))
#pragma warning restore CA1031
        {
            throw new PasskeyException("The answer didn't check out.", ex);
        }

        // A counter that didn't go up means a copy of the key may be in use (WebAuthn §6.1.1). Synced passkeys keep it at 0.
        if ((result.SignCount != 0 || passkey.SignCount != 0) && result.SignCount <= passkey.SignCount)
        {
            throw new PasskeyException("The passkey's counter went backwards, so it may have been copied.");
        }

        return new PasskeyAssertionResult(passkey with { SignCount = result.SignCount, BackedUp = result.IsBackedUp, LastUsedAt = now });
    }
}
