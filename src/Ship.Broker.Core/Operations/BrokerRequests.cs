using System.Diagnostics.CodeAnalysis;
using System.Text.Json;
using Ship.Channel;

namespace Ship.Broker.Core.Operations;

/// <summary>Helpers every operation uses.</summary>
public static class BrokerRequests
{
    public const int MaxPasswordLength = 512;

    public static BrokerResponse InvalidRequest(BrokerRequest request)
    {
        ArgumentNullException.ThrowIfNull(request);
        return BrokerResponse.Fail(request.Id, BrokerErrorCodes.InvalidRequest, "The request was incomplete or malformed.");
    }

    /// <summary>Reads the payload as <typeparamref name="T"/>; false when it's missing or malformed.</summary>
    public static bool TryRead<T>(BrokerRequest request, [NotNullWhen(true)] out T? value)
        where T : class
    {
        ArgumentNullException.ThrowIfNull(request);
        value = null;
        if (request.Payload is not { } payload)
        {
            return false;
        }

        try
        {
            value = payload.Deserialize<T>(ChannelProtocol.JsonOptions);
        }
        catch (JsonException)
        {
            return false;
        }

        return value is not null;
    }

    public static bool IsValidPassword(string? password) => !string.IsNullOrEmpty(password) && password.Length <= MaxPasswordLength;

    /// <summary>The portal's id for a browser session, which tickets and reset tokens are bound to.</summary>
    public static bool IsValidPortalSession(string? portalSessionId) => portalSessionId is { Length: >= 16 and <= 128 };
}
