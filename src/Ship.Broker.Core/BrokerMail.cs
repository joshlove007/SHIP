namespace Ship.Broker.Core;

/// <summary>A message to one recipient. Bodies may contain one-time codes, so this type never prints them.</summary>
public sealed record BrokerMail(string To, string Subject, string TextBody, string? HtmlBody = null)
{
    public override string ToString() => $"{nameof(BrokerMail)} {{ To = {To}, Subject = {Subject} }}";
}
