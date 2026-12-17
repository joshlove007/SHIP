using System.Text.Json;
using Ship.Channel;

namespace Ship.Broker;

/// <summary>Where the broker connects and which portal certificate it trusts. Not secret; the private key stays in the Windows key store.</summary>
internal sealed record BrokerSettings(Uri ChannelUrl, string PortalFingerprint, string CertificateThumbprint)
{
    public static string DefaultPath { get; } =
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "SHIP Broker", "broker.json");

    public static BrokerSettings? Load(string path)
    {
        if (!File.Exists(path))
        {
            return null;
        }

        return JsonSerializer.Deserialize<BrokerSettings>(File.ReadAllBytes(path), ChannelProtocol.JsonOptions);
    }

    public void Save(string path)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        var temp = path + ".tmp";
        File.WriteAllBytes(temp, JsonSerializer.SerializeToUtf8Bytes(this, ChannelProtocol.JsonOptions));
        File.Move(temp, path, overwrite: true);
    }
}
