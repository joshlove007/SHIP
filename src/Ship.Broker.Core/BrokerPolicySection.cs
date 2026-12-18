namespace Ship.Broker.Core;

/// <summary>A policy class and the policy.json section it's bound from, registered by <see cref="BrokerPolicy.AddBrokerPolicy{TPolicy}"/>.</summary>
public sealed record BrokerPolicySection(Type PolicyType, string SectionName);
