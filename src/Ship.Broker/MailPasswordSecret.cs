using Ship.Broker.Core.Mail;
using Ship.Broker.Core.Settings;

namespace Ship.Broker;

/// <summary>The Mail password in Settings: stored with <see cref="MailPassword"/>, the same DPAPI file <c>mail set-password</c> writes.</summary>
internal sealed class MailPasswordSecret(string path) : ISettingSecret
{
    public MailPasswordSecret()
        : this(MailPassword.DefaultPath)
    {
    }

    public string Section => MailPolicy.SectionName;

    public string Setting => nameof(MailPolicy.Password);

    public bool IsSet => MailPassword.Exists(path);

    public void Save(string value) => MailPassword.Save(path, value);

    public void Clear() => MailPassword.Delete(path);
}
