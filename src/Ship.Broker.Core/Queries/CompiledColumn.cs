using Ship.Broker.Core.Admin;
using Ship.Channel;

namespace Ship.Broker.Core.Queries;

/// <summary>One of a query's own columns: its heading, what it reads and how a value is shown.</summary>
internal sealed record CompiledColumn(AdminQueryColumn Column, IReadOnlyList<string> Attributes, Func<AdminEntry, string?> Value);
