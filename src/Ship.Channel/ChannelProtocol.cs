using System.Text.Json;
using System.Text.Json.Serialization;

namespace Ship.Channel;

/// <summary>Version of the portal/broker protocol. Bumped on breaking changes to the messages below.</summary>
public static class ChannelProtocol
{
    public const int Version = 1;

    /// <summary>Path of the WebSocket endpoint on the portal's channel port.</summary>
    public const string Path = "/broker/channel";

    /// <summary>Header carrying the one-time enrollment code on a broker's first connection.</summary>
    public const string EnrollmentHeader = "X-Ship-Enrollment";

    /// <summary>Largest single message either side accepts (photos travel over the channel).</summary>
    public const int MaxMessageBytes = 16 * 1024 * 1024;

    public static JsonSerializerOptions JsonOptions { get; } = CreateJsonOptions();

    private static JsonSerializerOptions CreateJsonOptions()
    {
        var options = new JsonSerializerOptions(JsonSerializerDefaults.Web)
        {
            DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
        };
        options.Converters.Add(new JsonStringEnumConverter(JsonNamingPolicy.CamelCase));
        options.MakeReadOnly(populateMissingResolver: true);
        return options;
    }
}

public enum ChannelMessageType
{
    Hello,
    Request,
    Response,
}

/// <summary>One WebSocket text message. Exactly one of the payload properties is set, matching <see cref="Type"/>.</summary>
public sealed record ChannelMessage
{
    public required ChannelMessageType Type { get; init; }

    public BrokerHello? Hello { get; init; }

    public BrokerRequest? Request { get; init; }

    public BrokerResponse? Response { get; init; }
}

/// <summary>First message a broker sends after connecting.</summary>
/// <param name="NoObjectGuid">
/// The directory has no objectGUID (OpenLDAP), so the portal never names a saved user or group to a Dock host
/// (<c>dock:changed</c>, §17). Brokers that leave it out serve Active Directory.
/// </param>
/// <param name="CanSelfUpdate">
/// The broker can update itself when the portal asks (<see cref="BrokerUpdateOperations"/>). Brokers from before 1.6 don't
/// send it, so the portal keeps offering them the command to paste.
/// </param>
public sealed record BrokerHello(int ProtocolVersion, string BrokerVersion, string MachineName, string? DomainName, bool NoObjectGuid = false, bool CanSelfUpdate = false);

/// <summary>A request from the portal. The broker rejects it outside <see cref="IssuedAt"/>..<see cref="ExpiresAt"/> or when its id was already seen.</summary>
/// <param name="ClientAddress">
/// The browser's IP address as the portal saw it, for requests made on someone's behalf that can lead to a security notice
/// ("your password was changed ... from 203.0.113.7"). Only informational: it's never used to decide anything, and the broker
/// refuses a request whose address isn't one (<see cref="MaxClientAddressLength"/>).
/// </param>
public sealed record BrokerRequest(Guid Id, string Operation, DateTimeOffset IssuedAt, DateTimeOffset ExpiresAt, JsonElement? Payload = null, string? ClientAddress = null)
{
    public const int MaxClientAddressLength = 64;
}

public sealed record BrokerResponse(Guid Id, bool Success, JsonElement? Payload = null, string? ErrorCode = null, string? ErrorMessage = null)
{
    public static BrokerResponse Ok<T>(Guid id, T payload) =>
        new(id, true, JsonSerializer.SerializeToElement(payload, ChannelProtocol.JsonOptions));

    public static BrokerResponse Fail(Guid id, string errorCode, string errorMessage) =>
        new(id, false, ErrorCode: errorCode, ErrorMessage: errorMessage);

    public T? PayloadAs<T>() => Payload is { } payload ? payload.Deserialize<T>(ChannelProtocol.JsonOptions) : default;
}

public static class BrokerOperations
{
    public const string Ping = "ping";

    /// <summary><see cref="PasswordSignInRequest"/> → <see cref="SignInResult"/>.</summary>
    public const string SignInWithPassword = "auth.password";

    /// <summary><see cref="SessionRequest"/> → <see cref="UserProfile"/>, read as the signed-in user.</summary>
    public const string GetMyProfile = "user.me";

    /// <summary>No payload → <see cref="PasswordPolicy"/>.</summary>
    public const string GetPasswordPolicy = "password.policy";

    /// <summary><see cref="PasswordChangeRequest"/> → <see cref="PasswordChangeResult"/>.</summary>
    public const string ChangePassword = "password.change";
}

public sealed record PingResult(DateTimeOffset BrokerTime);

/// <summary>Well-known <see cref="BrokerResponse.ErrorCode"/> values.</summary>
public static class BrokerErrorCodes
{
    public const string Rejected = "rejected";
    public const string UnknownOperation = "unknown_operation";
    public const string BrokerError = "broker_error";
    public const string Busy = "busy";
    public const string InvalidRequest = "invalid_request";

    /// <summary>Wrong password, unknown or disabled account, or an account that may not sign in. Deliberately one code.</summary>
    public const string InvalidCredentials = "invalid_credentials";

    /// <summary>The password was right but has expired or must be changed at next sign-in.</summary>
    public const string PasswordChangeRequired = "password_change_required";

    /// <summary>
    /// The password was right but has expired, and the directory no longer lets it be used even to change it (OpenLDAP
    /// with no grace logins left): only a reset (forgotten password, or an administrator) helps. No session is issued.
    /// </summary>
    public const string PasswordExpiredNoChange = "password_expired_no_change";

    public const string Throttled = "throttled";

    /// <summary>The current password was right, but the new one breaks a domain rule (length, complexity, history, minimum age).</summary>
    public const string PasswordRejected = "password_rejected";

    /// <summary>The directory doesn't allow this account to change its password.</summary>
    public const string Denied = "denied";

    /// <summary>The session ticket is missing, forged, expired or belongs to another portal session.</summary>
    public const string InvalidSession = "invalid_session";

    /// <summary>Used by the portal when no broker answered at all.</summary>
    public const string Unavailable = "unavailable";
}
