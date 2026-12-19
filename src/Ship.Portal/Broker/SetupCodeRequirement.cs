namespace Ship.Portal.Broker;

/// <summary>When setup asks for the code from the container log (<c>Ship__Setup__RequireCode</c>).</summary>
internal enum SetupCodeRequirement
{
    /// <summary>Not from a home or office address SHIP can vouch for (see <see cref="Hosting.ProxyTrust.PrivateClient"/>); always otherwise.</summary>
    Auto,

    /// <summary>Always, wherever the browser is.</summary>
    Always,
}
