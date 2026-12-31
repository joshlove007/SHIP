using System.Text.Json;
using Ship.Channel;

namespace Ship.Broker.Linux.Pairing;

/// <summary>
/// Where the broker connects and which portal certificate it trusts (<c>broker.json</c>). Not secret; the channel key is in
/// <c>identity.pfx</c> next to it. The same content as the Windows broker's file.
/// </summary>
internal sealed record BrokerSettings(Uri ChannelUrl, string PortalFingerprint, string CertificateThumbprint)
{
    public static BrokerSettings? Load(BrokerFolder folder)
    {
        ArgumentNullException.ThrowIfNull(folder);
        return File.Exists(folder.BrokerSettingsPath)
            ? JsonSerializer.Deserialize<BrokerSettings>(File.ReadAllBytes(folder.BrokerSettingsPath), ChannelProtocol.JsonOptions)
            : null;
    }

    /// <summary>Saves the settings in one step. The folder must exist (<see cref="BrokerFolder.Ensure"/>).</summary>
    public void Save(BrokerFolder folder)
    {
        ArgumentNullException.ThrowIfNull(folder);
        PrivateFiles.Replace(folder.BrokerSettingsPath, JsonSerializer.SerializeToUtf8Bytes(this, ChannelProtocol.JsonOptions));
    }
}
