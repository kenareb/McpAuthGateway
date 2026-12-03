using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Linq;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using McpAuthGateway.Core.Analysis;
using McpAuthGateway.Core.Audit;
using McpAuthGateway.Core.Authorization;
using McpAuthGateway.Core.Connectors;
using McpAuthGateway.Core.Diagnostics;
using McpAuthGateway.Core.Identity;
using McpAuthGateway.Core.Tools;
using Microsoft.Extensions.Logging;

namespace McpAuthGateway.Core.Pipeline;

/// <summary>
/// Policy enforcement point. <c>tools/list</c> filters coarsely (convenience), <c>tools/call</c> enforces coarse and fine checks (security boundary).
/// Every error leads to rejection (fail closed).
/// </summary>
public sealed partial class ToolInvocationPipeline : IToolInvocationPipeline
{
    public const string ReasonIndeterminate = "indeterminate";
    public const string ReasonAnalyzerError = "analyzer_error";
    public const string ReasonConnectorMissing = "connector_missing";
    public const string ReasonUpstreamError = "upstream_error";

    private const string UpstreamMessage = "The downstream call failed.";

    private readonly IToolCatalog _catalog;
    private readonly IAuthorizationDecisionPoint _pdp;
    private readonly Dictionary<string, IApiConnector> _connectors;
    private readonly IAuditSink _audit;
    private readonly TimeProvider _time;
    private readonly ILogger<ToolInvocationPipeline> _logger;

    public ToolInvocationPipeline(
        IToolCatalog catalog,
        IAuthorizationDecisionPoint pdp,
        IEnumerable<IApiConnector> connectors,
        IAuditSink audit,
        TimeProvider time,
        ILogger<ToolInvocationPipeline> logger)
    {
        ArgumentNullException.ThrowIfNull(connectors);
        _catalog = catalog;
        _pdp = pdp;
        _connectors = connectors.ToDictionary(c => c.Name, StringComparer.Ordinal);
        _audit = audit;
        _time = time;
        _logger = logger;
    }

    public async ValueTask<IReadOnlyList<ToolDescriptor>> ListAsync(Subject subject, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(subject);
        var started = _time.GetTimestamp();
        var tools = _catalog.All;
        var requests = tools.Select(t => AuthorizationRequest.Coarse(subject, t.Permission.Action, t.Permission.ResourceType)).ToList();

        IReadOnlyList<AuthorizationDecision> decisions;
        using var activity = GatewayTelemetry.ActivitySource.StartActivity("authz.check.batch");
        var pdpStarted = _time.GetTimestamp();
        try
        {
            decisions = await _pdp.CheckBatchAsync(requests, ct).ConfigureAwait(false);
            if (decisions.Count != requests.Count)
            {
                throw new InvalidOperationException($"PDP returned {decisions.Count} decisions instead of {requests.Count}.");
            }
        }
        catch (Exception ex) when (!IsCallerCancellation(ex, ct))
        {
            Log.PdpFailed(_logger, ex);
            activity?.SetStatus(ActivityStatusCode.Error);
            decisions = requests.Select(_ => (AuthorizationDecision)new Indeterminate(ex.GetType().Name)).ToList();
        }
        finally
        {
            GatewayTelemetry.PdpDuration.Record(_time.GetElapsedTime(pdpStarted).TotalMilliseconds);
        }

        var visible = tools.Where((_, i) => decisions[i] is Permit).ToList();
        var outcome = decisions.Any(d => d is Indeterminate) ? AuditOutcome.Indeterminate : AuditOutcome.Permitted;

        var trace = new CallTrace(subject, started);
        await WriteAuditAsync(trace, AuditOperation.ListTools, outcome, null, ct, visible.Count, tools.Count - visible.Count).ConfigureAwait(false);
        return visible;
    }

    public async ValueTask<ToolInvocationResult> InvokeAsync(Subject subject, string toolName, JsonElement arguments, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(subject);
        var trace = new CallTrace(subject, _time.GetTimestamp()) { Tool = toolName };

        if (!_catalog.TryGet(toolName, out var tool))
        {
            return await CompleteAsync(trace, AuditOutcome.NotFound, null, new ToolNotFound(), ct).ConfigureAwait(false);
        }

        trace.Action = tool.Permission.Action;
        var coarse = AuthorizationRequest.Coarse(subject, tool.Permission.Action, tool.Permission.ResourceType);
        trace.Resource = coarse.Resource;

        var coarseDecision = await DecideAsync(coarse, "authz.check.coarse", ct).ConfigureAwait(false);
        if (coarseDecision is not Permit)
        {
            return await RejectAsync(trace, coarseDecision, ct).ConfigureAwait(false);
        }

        var (analyzerFailed, analysis) = await AnalyzeAsync(tool, arguments, ct).ConfigureAwait(false);
        if (analyzerFailed)
        {
            return await CompleteAsync(trace, AuditOutcome.Indeterminate, ReasonAnalyzerError, new ToolDenied(ReasonAnalyzerError, []), ct).ConfigureAwait(false);
        }

        // AnalysisResult is either AnalysisOk or AnalysisInvalid.
        if (analysis is not AnalysisOk ok)
        {
            var message = ((AnalysisInvalid)analysis.Value!).Message;
            return await CompleteAsync(trace, AuditOutcome.ValidationFailed, null, new ToolValidationFailed(message), ct).ConfigureAwait(false);
        }

        trace.Resource = ok.Footprint.Resource;
        trace.Attributes = ok.Footprint.Attributes;

        var fine = AuthorizationRequest.Fine(subject, tool.Permission.Action, ok.Footprint.Resource, ok.Footprint.Attributes);
        var fineDecision = await DecideAsync(fine, "authz.check.fine", ct).ConfigureAwait(false);
        if (fineDecision is not Permit permit)
        {
            return await RejectAsync(trace, fineDecision, ct).ConfigureAwait(false);
        }

        trace.Constraints = permit.Constraints;

        if (!_connectors.TryGetValue(tool.ConnectorName, out var connector))
        {
            Log.ConnectorMissing(_logger, tool.ConnectorName, toolName);
            return await CompleteAsync(trace, AuditOutcome.UpstreamFailed, ReasonConnectorMissing, new ToolUpstreamFailed(UpstreamMessage), ct).ConfigureAwait(false);
        }

        ConnectorResult result;
        using (var connectorActivity = GatewayTelemetry.ActivitySource.StartActivity("connector.invoke"))
        {
            connectorActivity?.SetTag("connector.name", tool.ConnectorName);
            try
            {
                result = await connector.InvokeAsync(new ConnectorCall(tool.Operation, ok.NormalizedArguments, subject, permit.Constraints), ct).ConfigureAwait(false);
            }
            catch (Exception ex) when (!IsCallerCancellation(ex, ct))
            {
                connectorActivity?.SetStatus(ActivityStatusCode.Error);
                Log.ConnectorFailed(_logger, ex, tool.ConnectorName, toolName);
                return await CompleteAsync(trace, AuditOutcome.UpstreamFailed, ReasonUpstreamError, new ToolUpstreamFailed(UpstreamMessage), ct).ConfigureAwait(false);
            }
        }

        return result.IsNotFound
            ? await CompleteAsync(trace, AuditOutcome.NotFound, null, new ToolNotFound(), ct).ConfigureAwait(false)
            : await CompleteAsync(trace, AuditOutcome.Permitted, null, new ToolSucceeded(result.Content), ct).ConfigureAwait(false);
    }

    private async ValueTask<(bool Failed, AnalysisResult Result)> AnalyzeAsync(ToolDescriptor tool, JsonElement arguments, CancellationToken ct)
    {
        using var activity = GatewayTelemetry.ActivitySource.StartActivity("tool.analyze");
        try
        {
            return (false, await tool.Analyzer.AnalyzeAsync(tool, arguments, ct).ConfigureAwait(false));
        }
        catch (Exception ex) when (!IsCallerCancellation(ex, ct))
        {
            activity?.SetStatus(ActivityStatusCode.Error);
            Log.AnalyzerFailed(_logger, ex, tool.Name);
            return (true, default);
        }
    }

    private async ValueTask<AuthorizationDecision> DecideAsync(AuthorizationRequest request, string spanName, CancellationToken ct)
    {
        using var activity = GatewayTelemetry.ActivitySource.StartActivity(spanName);
        var started = _time.GetTimestamp();
        try
        {
            return await _pdp.CheckAsync(request, ct).ConfigureAwait(false);
        }
        catch (Exception ex) when (!IsCallerCancellation(ex, ct))
        {
            activity?.SetStatus(ActivityStatusCode.Error);
            Log.PdpFailed(_logger, ex);
            return new Indeterminate(ex.GetType().Name);
        }
        finally
        {
            GatewayTelemetry.PdpDuration.Record(_time.GetElapsedTime(started).TotalMilliseconds);
        }
    }

    /// <summary>Called for every decision other than <see cref="Permit"/>; anything that is not a <see cref="Deny"/> counts as indeterminate.</summary>
    private ValueTask<ToolInvocationResult> RejectAsync(CallTrace trace, AuthorizationDecision decision, CancellationToken ct) =>
        decision is Deny deny
            ? CompleteAsync(trace, AuditOutcome.Denied, deny.ReasonCode, new ToolDenied(deny.ReasonCode, deny.DeniedAttributes), ct)
            : CompleteAsync(trace, AuditOutcome.Indeterminate, ReasonIndeterminate, new ToolDenied(ReasonIndeterminate, []), ct);

    private async ValueTask<ToolInvocationResult> CompleteAsync(CallTrace trace, AuditOutcome outcome, string? reasonCode, ToolInvocationResult result, CancellationToken ct)
    {
        await WriteAuditAsync(trace, AuditOperation.CallTool, outcome, reasonCode, ct).ConfigureAwait(false);
        return result;
    }

    private async ValueTask WriteAuditAsync(CallTrace trace, AuditOperation operation, AuditOutcome outcome, string? reasonCode, CancellationToken ct, int? visible = null, int? hidden = null)
    {
        GatewayTelemetry.Decisions.Add(1, new KeyValuePair<string, object?>("operation", operation.ToString()), new KeyValuePair<string, object?>("outcome", outcome.ToString()));

        string? policyVersion = null;
        try
        {
            policyVersion = await _pdp.GetPolicyVersionAsync(ct).ConfigureAwait(false);
        }
#pragma warning disable CA1031 // A missing policy version must not prevent the audit event.
        catch (Exception ex)
#pragma warning restore CA1031
        {
            Log.PolicyVersionFailed(_logger, ex);
        }

        try
        {
            var evt = new AuditEvent(
                _time.GetUtcNow(),
                Activity.Current?.TraceId.ToHexString() ?? Guid.NewGuid().ToString("N"),
                operation,
                trace.Subject.Issuer,
                trace.Subject.SubjectId,
                trace.Subject.ClientId,
                trace.Tool,
                trace.Action,
                trace.Resource,
                trace.Attributes.Select(a => $"{a.EntityType}.{a.Property}").Distinct(StringComparer.Ordinal).ToList(),
                outcome,
                reasonCode,
                trace.Constraints,
                policyVersion,
                _time.GetElapsedTime(trace.Started),
                visible,
                hidden);
            await _audit.WriteAsync(evt, ct).ConfigureAwait(false);
        }
#pragma warning disable CA1031 // Auditing must never make the pipeline fail.
        catch (Exception ex)
#pragma warning restore CA1031
        {
            Log.AuditFailed(_logger, ex);
        }
    }

    private static bool IsCallerCancellation(Exception ex, CancellationToken ct) =>
        ex is OperationCanceledException && ct.IsCancellationRequested;

    private sealed class CallTrace(Subject subject, long started)
    {
        public Subject Subject { get; } = subject;

        public long Started { get; } = started;

        public string? Tool { get; set; }

        public string? Action { get; set; }

        public ResourceRef? Resource { get; set; }

        public IReadOnlyList<AttributeRef> Attributes { get; set; } = [];

        public IReadOnlyList<RowConstraint> Constraints { get; set; } = [];
    }

    private static partial class Log
    {
        [LoggerMessage(1, LogLevel.Error, "PDP call failed; decision is Indeterminate.")]
        public static partial void PdpFailed(ILogger logger, Exception ex);

        [LoggerMessage(2, LogLevel.Error, "Analyzer for tool {Tool} failed.")]
        public static partial void AnalyzerFailed(ILogger logger, Exception ex, string tool);

        [LoggerMessage(3, LogLevel.Error, "Connector {Connector} for tool {Tool} is not registered.")]
        public static partial void ConnectorMissing(ILogger logger, string connector, string tool);

        [LoggerMessage(4, LogLevel.Error, "Connector {Connector} for tool {Tool} failed.")]
        public static partial void ConnectorFailed(ILogger logger, Exception ex, string connector, string tool);

        [LoggerMessage(5, LogLevel.Error, "Audit event could not be written.")]
        public static partial void AuditFailed(ILogger logger, Exception ex);

        [LoggerMessage(6, LogLevel.Warning, "Policy version unavailable; writing audit event without version.")]
        public static partial void PolicyVersionFailed(ILogger logger, Exception ex);
    }
}
