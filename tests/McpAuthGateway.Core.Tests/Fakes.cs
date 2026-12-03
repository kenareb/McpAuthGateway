using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using McpAuthGateway.Core.Analysis;
using McpAuthGateway.Core.Audit;
using McpAuthGateway.Core.Authorization;
using McpAuthGateway.Core.Connectors;
using McpAuthGateway.Core.Identity;
using McpAuthGateway.Core.Pipeline;
using McpAuthGateway.Core.Tools;
using Shouldly;

namespace McpAuthGateway.Core.Tests;

internal static class TestData
{
    public static Subject Alice { get; } = new("https://idp.test/", "alice", null, "mcp-client", new HashSet<string> { "mcp:tools" }, new HashSet<string> { "hr" });

    public static JsonElement EmptyArgs { get; } = JsonElement.Parse("{}");

    public static AttributeRef Price { get; } = new("Products", "UnitPrice", AttributeUsage.Selected, "price:read");

    public static AttributeRef Name { get; } = new("Products", "ProductName", AttributeUsage.Selected, "article:read");

    public static AccessFootprint Footprint { get; } = new(new ResourceRef("Products", null, null), [Name, Price]);

    public static RowConstraint NotDiscontinued { get; } =
        new("Products", new ComparisonPredicate("Discontinued", ComparisonOperator.Eq, [false]));

    public static ToolDescriptor Tool(string name, IAccessFootprintAnalyzer analyzer, string action = "article:list", string connector = "northwind") =>
        new(name, name, JsonElement.Parse("""{"type":"object"}"""), new PermissionRequirement(action, "Products"), analyzer, connector, "Query" + name);

    public static AuthorizationDecision Decision(string code) => code switch
    {
        "permit" => Permit.Unconstrained,
        "deny" => Deny.Because("no_role"),
        "indeterminate" => new Indeterminate("timeout"),
        _ => throw new ArgumentOutOfRangeException(nameof(code)),
    };
}

internal static class ResultAssertions
{
    public static ToolSucceeded ShouldBeSucceeded(this ToolInvocationResult r) => r is ToolSucceeded x ? x : throw Fail<ToolSucceeded>(r);

    public static ToolDenied ShouldBeDenied(this ToolInvocationResult r) => r is ToolDenied x ? x : throw Fail<ToolDenied>(r);

    public static ToolNotFound ShouldBeNotFound(this ToolInvocationResult r) => r is ToolNotFound x ? x : throw Fail<ToolNotFound>(r);

    public static ToolValidationFailed ShouldBeValidationFailed(this ToolInvocationResult r) => r is ToolValidationFailed x ? x : throw Fail<ToolValidationFailed>(r);

    public static ToolUpstreamFailed ShouldBeUpstreamFailed(this ToolInvocationResult r) => r is ToolUpstreamFailed x ? x : throw Fail<ToolUpstreamFailed>(r);

    public static string Kind(this ToolInvocationResult r) => r switch
    {
        ToolSucceeded => "succeeded",
        ToolNotFound => "not_found",
        ToolDenied => "denied",
        ToolValidationFailed => "validation_failed",
        ToolUpstreamFailed => "upstream_failed",
    };

    private static ShouldAssertException Fail<T>(ToolInvocationResult r) => new($"Expected {typeof(T).Name}, but was {r.Kind()}.");
}

/// <summary>Shared log of all fakes, used to verify the order of pipeline steps.</summary>
internal sealed class StepLog
{
    public List<string> Steps { get; } = [];
}

internal sealed class ScriptedDecisionPoint(StepLog log, Func<AuthorizationRequest, AuthorizationDecision> decide) : IAuthorizationDecisionPoint
{
    public List<AuthorizationRequest> Requests { get; } = [];

    public int CheckCalls { get; private set; }

    public int BatchCalls { get; private set; }

    public string? PolicyVersion { get; set; } = "v1";

    public Exception? ThrowOnCheck { get; set; }

    public Exception? ThrowOnVersion { get; set; }

    public int? BatchResultCountOverride { get; set; }

    public ValueTask<AuthorizationDecision> CheckAsync(AuthorizationRequest request, CancellationToken ct)
    {
        CheckCalls++;
        Requests.Add(request);
        log.Steps.Add(request.Attributes.Count == 0 ? "pdp:coarse" : "pdp:fine");
        if (ThrowOnCheck is not null)
        {
            throw ThrowOnCheck;
        }

        return ValueTask.FromResult(decide(request));
    }

    public ValueTask<IReadOnlyList<AuthorizationDecision>> CheckBatchAsync(IReadOnlyList<AuthorizationRequest> requests, CancellationToken ct)
    {
        BatchCalls++;
        Requests.AddRange(requests);
        log.Steps.Add("pdp:batch");
        if (ThrowOnCheck is not null)
        {
            throw ThrowOnCheck;
        }

        var decisions = requests.Select(decide).ToList();
        if (BatchResultCountOverride is { } n)
        {
            decisions = decisions.Take(n).ToList();
        }

        return ValueTask.FromResult<IReadOnlyList<AuthorizationDecision>>(decisions);
    }

    public ValueTask<string?> GetPolicyVersionAsync(CancellationToken ct) =>
        ThrowOnVersion is not null ? throw ThrowOnVersion : ValueTask.FromResult(PolicyVersion);
}

internal sealed class ScriptedAnalyzer(StepLog log, Func<JsonElement, AnalysisResult> analyze) : IAccessFootprintAnalyzer
{
    public Exception? Throw { get; set; }

    public static JsonElement Normalized { get; } = JsonElement.Parse("""{"select":"ProductName,UnitPrice"}""");

    public static ScriptedAnalyzer Ok(StepLog log) => new(log, _ => new AnalysisOk(TestData.Footprint, Normalized));

    public ValueTask<AnalysisResult> AnalyzeAsync(ToolDescriptor tool, JsonElement arguments, CancellationToken ct)
    {
        log.Steps.Add("analyze");
        if (Throw is not null)
        {
            throw Throw;
        }

        return ValueTask.FromResult(analyze(arguments));
    }
}

internal sealed class RecordingConnector(StepLog log, string name = "northwind") : IApiConnector
{
    public static JsonElement Payload { get; } = JsonElement.Parse("""{"items":[{"ProductName":"Chai"}]}""");

    public string Name { get; } = name;

    public ConnectorCall? LastCall { get; private set; }

    public Exception? Throw { get; set; }

    public bool NotFound { get; set; }

    public ValueTask<ConnectorResult> InvokeAsync(ConnectorCall request, CancellationToken ct)
    {
        log.Steps.Add("connector");
        LastCall = request;
        if (Throw is not null)
        {
            throw Throw;
        }

        return ValueTask.FromResult(NotFound ? ConnectorResult.NotFound : new ConnectorResult(Payload));
    }
}

internal sealed class RecordingAuditSink : IAuditSink
{
    public List<AuditEvent> Events { get; } = [];

    public Exception? Throw { get; set; }

    public ValueTask WriteAsync(AuditEvent evt, CancellationToken ct)
    {
        if (Throw is not null)
        {
            throw Throw;
        }

        Events.Add(evt);
        return ValueTask.CompletedTask;
    }
}

internal sealed class StaticContributor(params ToolDescriptor[] tools) : IToolCatalogContributor
{
    public IEnumerable<ToolDescriptor> GetTools() => tools;
}
