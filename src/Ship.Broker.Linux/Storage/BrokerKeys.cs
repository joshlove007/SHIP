using Ship.Broker.Core.Authenticator;
using Ship.Broker.Core.Questions;
using Ship.Broker.Core.SecureAccount;

namespace Ship.Broker.Linux.Storage;

/// <summary>The security answer pepper (<c>answer-pepper.bin</c>): losing it means users set up their security questions again.</summary>
internal sealed class AnswerPepperKeyFile(BrokerFolder folder) : IAnswerPepper
{
    private readonly RandomKeyFile _file = new(folder.In("answer-pepper.bin"), "users will have to set up their security questions again");

    public ReadOnlyMemory<byte> Value => _file.Value;

    public AnswerPepperStatus Status => new(true, _file.CreatedAt, BrokerKeyLocation.Text(folder));
}

/// <summary>The authenticator key (<c>authenticator-key.bin</c>): losing it means authenticators saved by SHIP stop working and admins reset them.</summary>
internal sealed class AuthenticatorKeyFile(BrokerFolder folder) : IAuthenticatorKey
{
    private readonly RandomKeyFile _file = new(folder.In("authenticator-key.bin"), "users will have to set up their authenticator apps again");

    public ReadOnlyMemory<byte> Value => _file.Value;

    public AuthenticatorKeyStatus Status => new(true, _file.CreatedAt, BrokerKeyLocation.Text(folder));
}

/// <summary>The key for "Wasn't me" links (<c>secure-link-key.bin</c>): losing it only means links already sent stop working.</summary>
internal sealed class SecureLinkKeyFile(BrokerFolder folder) : ISecureLinkKey
{
    private readonly RandomKeyFile _file = new(folder.In("secure-link-key.bin"), "\"Wasn't me\" links already sent stop working");

    public ReadOnlyMemory<byte> Value => _file.Value;
}

/// <summary>How Settings says where the broker's keys are kept.</summary>
internal static class BrokerKeyLocation
{
    public static string Text(BrokerFolder folder) => $"in the broker's data folder ({folder.Path})";
}
