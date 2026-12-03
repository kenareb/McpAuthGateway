using System;
using System.Collections.Concurrent;
using System.Diagnostics;
using System.Linq;
using System.Threading.Tasks;
using McpAuthGateway.Core.Authorization;
using McpAuthGateway.Core.Diagnostics;
using McpAuthGateway.Core.Pipeline;
using McpAuthGateway.Core.Tools;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Time.Testing;
using Shouldly;
using Xunit;

namespace McpAuthGateway.Core.Tests;

/// <summary>Spans of plan section 12.3 and their error status, recorded with a real activity listener.</summary>
public sealed class PipelineTelemetryTests : IDisposable
{
    private const string TestSourceName = "McpAuthGateway.Core.Tests.Telemetry";

    private static readonly ActivitySource TestSource = new(TestSourceName);

    private readonly ConcurrentQueue<Activity> _stopped = new();
    private readonly ActivityListener _listener;
    private readonly StepLog _log = new();
    private readonly ScriptedAnalyzer _analyzer;
    private readonly RecordingConnector _connector;
    private readonly ScriptedDecisionPoint _pdp;

    public PipelineTelemetryTests()
    {
        _listener = new ActivityListener
        {
            ShouldListenTo = s => s.Name is GatewayTelemetry.Name or TestSourceName,
            Sample = (ref ActivityCreationOptions<ActivityContext> _) => ActivitySamplingResult.AllDataAndRecorded,
            ActivityStopped = _stopped.Enqueue,
        };
        ActivitySource.AddActivityListener(_listener);
        _analyzer = ScriptedAnalyzer.Ok(_log);
        _connector = new RecordingConnector(_log);
        _pdp = new ScriptedDecisionPoint(_log, _ => Permit.Unconstrained);
    }

    [Fact]
    public async Task Successful_call_produces_the_span_chain()
    {
        var spans = await TraceAsync(p => p.InvokeAsync(TestData.Alice, "articles_query", TestData.EmptyArgs, TestContext.Current.CancellationToken).AsTask());

        spans.Select(a => a.OperationName).ShouldBe(["authz.check.coarse", "tool.analyze", "authz.check.fine", "connector.invoke"]);
        spans.ShouldAllBe(a => a.Status != ActivityStatusCode.Error);
        spans.Single(a => a.OperationName == "connector.invoke").GetTagItem("connector.name").ShouldBe("northwind");
    }

    [Fact]
    public async Task Pdp_failure_marks_the_check_span_as_error()
    {
        _pdp.ThrowOnCheck = new TimeoutException();

        var spans = await TraceAsync(p => p.InvokeAsync(TestData.Alice, "articles_query", TestData.EmptyArgs, TestContext.Current.CancellationToken).AsTask());

        spans.ShouldHaveSingleItem().OperationName.ShouldBe("authz.check.coarse");
        spans[0].Status.ShouldBe(ActivityStatusCode.Error);
    }

    [Fact]
    public async Task Analyzer_failure_marks_the_analyze_span_as_error()
    {
        _analyzer.Throw = new InvalidOperationException("bug");

        var spans = await TraceAsync(p => p.InvokeAsync(TestData.Alice, "articles_query", TestData.EmptyArgs, TestContext.Current.CancellationToken).AsTask());

        spans.Single(a => a.OperationName == "tool.analyze").Status.ShouldBe(ActivityStatusCode.Error);
    }

    [Fact]
    public async Task Connector_failure_marks_the_connector_span_as_error()
    {
        _connector.Throw = new InvalidOperationException("down");

        var spans = await TraceAsync(p => p.InvokeAsync(TestData.Alice, "articles_query", TestData.EmptyArgs, TestContext.Current.CancellationToken).AsTask());

        spans.Single(a => a.OperationName == "connector.invoke").Status.ShouldBe(ActivityStatusCode.Error);
    }

    [Fact]
    public async Task List_with_failing_pdp_marks_the_list_span_as_error()
    {
        _pdp.ThrowOnCheck = new InvalidOperationException("down");

        var spans = await TraceAsync(p => p.ListAsync(TestData.Alice, TestContext.Current.CancellationToken).AsTask());

        spans.ShouldContain(a => a.Status == ActivityStatusCode.Error);
    }

    public void Dispose() => _listener.Dispose();

    /// <summary>Runs <paramref name="call"/> under a parent span and returns the pipeline spans of that trace in start order.</summary>
    private async Task<Activity[]> TraceAsync(Func<ToolInvocationPipeline, Task> call)
    {
        var pipeline = new ToolInvocationPipeline(
            new ToolCatalog([new StaticContributor(TestData.Tool("articles_query", _analyzer))]),
            _pdp,
            [_connector],
            new RecordingAuditSink(),
            new FakeTimeProvider(),
            NullLogger<ToolInvocationPipeline>.Instance);

        ActivityTraceId trace;
        using (var parent = TestSource.StartActivity("test")!)
        {
            trace = parent.TraceId;
            await call(pipeline);
        }

        return _stopped
            .Where(a => a.TraceId == trace && a.Source.Name == GatewayTelemetry.Name)
            .OrderBy(a => a.StartTimeUtc)
            .ToArray();
    }
}
