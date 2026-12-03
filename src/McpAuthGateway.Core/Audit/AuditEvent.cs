using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using McpAuthGateway.Core.Authorization;

namespace McpAuthGateway.Core.Audit;

public enum AuditOperation
{
    ListTools,
    CallTool,
}

public enum AuditOutcome
{
    Permitted,
    Denied,
    Indeterminate,
    NotFound,
    ValidationFailed,
    UpstreamFailed,
}

/// <summary>Traceable decision. Contains no tokens and no raw query values.</summary>
public sealed record AuditEvent(
    DateTimeOffset Timestamp,
    string CorrelationId,
    AuditOperation Operation,
    string Issuer,
    string SubjectId,
    string ClientId,
    string? Tool,
    string? Action,
    ResourceRef? Resource,
    IReadOnlyList<string> Attributes,
    AuditOutcome Outcome,
    string? ReasonCode,
    IReadOnlyList<RowConstraint> AppliedConstraints,
    string? PolicyVersion,
    TimeSpan Duration,
    int? VisibleTools = null,
    int? HiddenTools = null);

/// <summary>Sink for audit events. Failures here must never make the pipeline fail.</summary>
public interface IAuditSink
{
    ValueTask WriteAsync(AuditEvent evt, CancellationToken ct);
}
