using System.Threading;
using System.Threading.Tasks;
using McpAuthGateway.Core.Audit;
using Microsoft.Extensions.Logging;

namespace McpAuthGateway.Host.Observability;

/// <summary>Writes audit events as structured log entries (category <c>McpAuthGateway.Audit</c>).</summary>
internal sealed partial class LoggingAuditSink(ILoggerFactory loggerFactory) : IAuditSink
{
    private readonly ILogger _logger = loggerFactory.CreateLogger("McpAuthGateway.Audit");

    public ValueTask WriteAsync(AuditEvent evt, CancellationToken ct)
    {
        Log.Decision(
            _logger,
            evt.Operation,
            evt.Outcome,
            evt.Tool,
            evt.Action,
            evt.Issuer,
            evt.SubjectId,
            evt.ClientId,
            evt.ReasonCode,
            string.Join(",", evt.Attributes),
            evt.AppliedConstraints.Count,
            evt.PolicyVersion,
            evt.Duration.TotalMilliseconds,
            evt.CorrelationId,
            evt.VisibleTools,
            evt.HiddenTools);
        return ValueTask.CompletedTask;
    }

    private static partial class Log
    {
        [LoggerMessage(200, LogLevel.Information,
            "Audit {Operation} {Outcome} tool={Tool} action={Action} iss={Issuer} sub={SubjectId} client={ClientId} reason={ReasonCode} " +
            "attributes={Attributes} constraints={ConstraintCount} policy={PolicyVersion} durationMs={DurationMs} correlation={CorrelationId} " +
            "visible={VisibleTools} hidden={HiddenTools}")]
        public static partial void Decision(
            ILogger logger,
            AuditOperation operation,
            AuditOutcome outcome,
            string? tool,
            string? action,
            string issuer,
            string subjectId,
            string clientId,
            string? reasonCode,
            string attributes,
            int constraintCount,
            string? policyVersion,
            double durationMs,
            string correlationId,
            int? visibleTools,
            int? hiddenTools);
    }
}
