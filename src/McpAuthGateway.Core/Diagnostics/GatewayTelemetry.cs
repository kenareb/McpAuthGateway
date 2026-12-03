using System.Diagnostics;
using System.Diagnostics.Metrics;

namespace McpAuthGateway.Core.Diagnostics;

/// <summary>Activity source and meter shared by the core and the adapters.</summary>
public static class GatewayTelemetry
{
    public const string Name = "McpAuthGateway";

    public static ActivitySource ActivitySource { get; } = new(Name);

    public static Meter Meter { get; } = new(Name);

    /// <summary>Decisions per operation and outcome (tag <c>outcome</c> includes <c>Indeterminate</c> for alerting).</summary>
    public static Counter<long> Decisions { get; } = Meter.CreateCounter<long>("mcpgw.decisions", description: "Tool decisions by operation and outcome.");

    public static Histogram<double> PdpDuration { get; } = Meter.CreateHistogram<double>("mcpgw.pdp.duration", unit: "ms", description: "Latency of PDP calls.");

    public static Counter<long> DecisionCacheLookups { get; } = Meter.CreateCounter<long>("mcpgw.decision_cache.lookups", description: "Decision cache lookups by hit/miss.");

    /// <summary>Tool arguments rejected by a query guard (invalid or disallowed query).</summary>
    public static Counter<long> GuardRejections { get; } = Meter.CreateCounter<long>("mcpgw.guard.rejections", description: "Tool arguments rejected by a query guard.");

    /// <summary>Enforcement failures that indicate misconfiguration or manipulation (alerting).</summary>
    public static Counter<long> EnforcementFailures { get; } = Meter.CreateCounter<long>("mcpgw.enforcement.failures", description: "Constraint or response guard violations.");
}
