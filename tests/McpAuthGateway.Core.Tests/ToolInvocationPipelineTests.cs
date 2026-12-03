using System;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using McpAuthGateway.Core.Analysis;
using McpAuthGateway.Core.Audit;
using McpAuthGateway.Core.Authorization;
using McpAuthGateway.Core.Pipeline;
using McpAuthGateway.Core.Tools;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Time.Testing;
using Shouldly;
using Xunit;

namespace McpAuthGateway.Core.Tests;

public sealed class ToolInvocationPipelineTests
{
    private readonly StepLog _log = new();
    private readonly RecordingAuditSink _audit = new();
    private readonly RecordingConnector _connector;
    private readonly ScriptedAnalyzer _analyzer;
    private AuthorizationDecision _coarse = Permit.Unconstrained;
    private AuthorizationDecision _fine = Permit.Unconstrained;

    public ToolInvocationPipelineTests()
    {
        _connector = new RecordingConnector(_log);
        _analyzer = ScriptedAnalyzer.Ok(_log);
        Pdp = new ScriptedDecisionPoint(_log, r => r.Attributes.Count == 0 ? _coarse : _fine);
    }

    private ScriptedDecisionPoint Pdp { get; }

    private ToolInvocationPipeline Create(params ToolDescriptor[] tools)
    {
        if (tools.Length == 0)
        {
            tools = [TestData.Tool("articles_query", _analyzer)];
        }

        return new ToolInvocationPipeline(
            new ToolCatalog([new StaticContributor(tools)]),
            Pdp,
            [_connector],
            _audit,
            new FakeTimeProvider(),
            NullLogger<ToolInvocationPipeline>.Instance);
    }

    [Theory]
    [InlineData("permit", true)]
    [InlineData("deny", false)]
    [InlineData("indeterminate", false)]
    public async Task List_shows_tool_only_on_permit(string decision, bool visible)
    {
        _coarse = TestData.Decision(decision);

        var tools = await Create().ListAsync(TestData.Alice, CancellationToken.None);

        tools.Any(t => t.Name == "articles_query").ShouldBe(visible);
    }

    [Fact]
    public async Task List_asks_pdp_once_with_coarse_requests_per_tool()
    {
        var pipeline = Create(
            TestData.Tool("articles_query", _analyzer, "article:list"),
            TestData.Tool("employees_query", _analyzer, "employee:list"));

        await pipeline.ListAsync(TestData.Alice, CancellationToken.None);

        Pdp.BatchCalls.ShouldBe(1);
        Pdp.CheckCalls.ShouldBe(0);
        Pdp.Requests.Select(r => r.Action).ShouldBe(["article:list", "employee:list"]);
        Pdp.Requests.ShouldAllBe(r => r.Attributes.Count == 0 && r.Resource!.Id == null);
    }

    [Fact]
    public async Task List_filters_each_tool_individually()
    {
        var pdp = new ScriptedDecisionPoint(_log, r => r.Action == "article:list" ? Permit.Unconstrained : Deny.Because("no_role"));
        var pipeline = new ToolInvocationPipeline(
            new ToolCatalog([new StaticContributor(TestData.Tool("articles_query", _analyzer, "article:list"), TestData.Tool("employees_query", _analyzer, "employee:list"))]),
            pdp, [_connector], _audit, new FakeTimeProvider(), NullLogger<ToolInvocationPipeline>.Instance);

        var tools = await pipeline.ListAsync(TestData.Alice, CancellationToken.None);

        tools.Select(t => t.Name).ShouldBe(["articles_query"]);
        var evt = _audit.Events.ShouldHaveSingleItem();
        evt.Operation.ShouldBe(AuditOperation.ListTools);
        evt.VisibleTools.ShouldBe(1);
        evt.HiddenTools.ShouldBe(1);
    }

    [Fact]
    public async Task List_hides_everything_when_pdp_fails()
    {
        Pdp.ThrowOnCheck = new TimeoutException();

        var tools = await Create().ListAsync(TestData.Alice, CancellationToken.None);

        tools.ShouldBeEmpty();
        _audit.Events.ShouldHaveSingleItem().Outcome.ShouldBe(AuditOutcome.Indeterminate);
    }

    [Fact]
    public async Task List_hides_everything_when_pdp_returns_wrong_number_of_decisions()
    {
        Pdp.BatchResultCountOverride = 0;

        var tools = await Create().ListAsync(TestData.Alice, CancellationToken.None);

        tools.ShouldBeEmpty();
    }

    [Theory]
    [InlineData("permit", "permit", "succeeded", "pdp:coarse,analyze,pdp:fine,connector")]
    [InlineData("permit", "deny", "denied", "pdp:coarse,analyze,pdp:fine")]
    [InlineData("permit", "indeterminate", "denied", "pdp:coarse,analyze,pdp:fine")]
    [InlineData("deny", "permit", "denied", "pdp:coarse")]
    [InlineData("deny", "deny", "denied", "pdp:coarse")]
    [InlineData("deny", "indeterminate", "denied", "pdp:coarse")]
    [InlineData("indeterminate", "permit", "denied", "pdp:coarse")]
    [InlineData("indeterminate", "deny", "denied", "pdp:coarse")]
    [InlineData("indeterminate", "indeterminate", "denied", "pdp:coarse")]
    public async Task Call_decision_matrix(string coarse, string fine, string expected, string steps)
    {
        _coarse = TestData.Decision(coarse);
        _fine = TestData.Decision(fine);

        var result = await Create().InvokeAsync(TestData.Alice, "articles_query", TestData.EmptyArgs, CancellationToken.None);

        result.Kind().ShouldBe(expected);
        string.Join(',', _log.Steps).ShouldBe(steps);
    }

    [Theory]
    [InlineData("deny", AuditOutcome.Denied, "no_role")]
    [InlineData("indeterminate", AuditOutcome.Indeterminate, ToolInvocationPipeline.ReasonIndeterminate)]
    public async Task Call_rejection_is_audited_with_outcome_and_reason(string fine, AuditOutcome outcome, string reason)
    {
        _fine = TestData.Decision(fine);

        await Create().InvokeAsync(TestData.Alice, "articles_query", TestData.EmptyArgs, CancellationToken.None);

        var evt = _audit.Events.ShouldHaveSingleItem();
        evt.Outcome.ShouldBe(outcome);
        evt.ReasonCode.ShouldBe(reason);
    }

    [Fact]
    public async Task Call_fine_check_uses_footprint_from_analyzer()
    {
        await Create().InvokeAsync(TestData.Alice, "articles_query", TestData.EmptyArgs, CancellationToken.None);

        Pdp.Requests.Count.ShouldBe(2);
        var coarse = Pdp.Requests[0];
        coarse.Action.ShouldBe("article:list");
        coarse.Attributes.ShouldBeEmpty();
        var fine = Pdp.Requests[1];
        fine.Action.ShouldBe("article:list");
        fine.Resource.ShouldBe(TestData.Footprint.Resource);
        fine.Attributes.ShouldBe([TestData.Name, TestData.Price]);
    }

    [Fact]
    public async Task Call_passes_normalized_arguments_and_constraints_to_connector()
    {
        _fine = new Permit([TestData.NotDiscontinued]);

        var result = await Create().InvokeAsync(TestData.Alice, "articles_query", TestData.EmptyArgs, CancellationToken.None);

        result.ShouldBeSucceeded().Content.GetRawText().ShouldBe(RecordingConnector.Payload.GetRawText());
        var call = _connector.LastCall.ShouldNotBeNull();
        call.Operation.ShouldBe("Queryarticles_query");
        call.NormalizedArguments.GetRawText().ShouldBe(ScriptedAnalyzer.Normalized.GetRawText());
        call.OnBehalfOf.ShouldBe(TestData.Alice);
        call.Constraints.ShouldBe([TestData.NotDiscontinued]);
    }

    [Fact]
    public async Task Call_fine_deny_reports_denied_attributes()
    {
        _fine = new Deny("attribute_denied", [TestData.Price]);

        var result = await Create().InvokeAsync(TestData.Alice, "articles_query", TestData.EmptyArgs, CancellationToken.None);

        var denied = result.ShouldBeDenied();
        denied.ReasonCode.ShouldBe("attribute_denied");
        denied.DeniedAttributes.ShouldBe([TestData.Price]);
    }

    [Fact]
    public async Task Call_connector_not_found_is_reported_like_unknown_tool()
    {
        _connector.NotFound = true;

        var result = await Create().InvokeAsync(TestData.Alice, "articles_query", TestData.EmptyArgs, CancellationToken.None);

        result.ShouldBeNotFound();
        var audit = _audit.Events.ShouldHaveSingleItem();
        audit.Outcome.ShouldBe(AuditOutcome.NotFound);
        audit.Tool.ShouldBe("articles_query");
    }

    [Fact]
    public async Task Call_unknown_tool_is_not_found_without_asking_pdp()
    {
        var result = await Create().InvokeAsync(TestData.Alice, "nope", TestData.EmptyArgs, CancellationToken.None);

        result.ShouldBeNotFound();
        Pdp.Requests.ShouldBeEmpty();
        _audit.Events.ShouldHaveSingleItem().Outcome.ShouldBe(AuditOutcome.NotFound);
    }

    [Fact]
    public async Task Call_invalid_arguments_return_hint_and_skip_fine_check()
    {
        var analyzer = new ScriptedAnalyzer(_log, _ => new AnalysisInvalid("Property 'Foo' does not exist."));

        var result = await Create(TestData.Tool("articles_query", analyzer)).InvokeAsync(TestData.Alice, "articles_query", TestData.EmptyArgs, CancellationToken.None);

        result.ShouldBeValidationFailed().Message.ShouldBe("Property 'Foo' does not exist.");
        string.Join(',', _log.Steps).ShouldBe("pdp:coarse,analyze");
        _audit.Events.ShouldHaveSingleItem().Outcome.ShouldBe(AuditOutcome.ValidationFailed);
    }

    [Fact]
    public async Task Call_pdp_failure_is_denied()
    {
        Pdp.ThrowOnCheck = new TimeoutException();

        var result = await Create().InvokeAsync(TestData.Alice, "articles_query", TestData.EmptyArgs, CancellationToken.None);

        result.ShouldBeDenied().ReasonCode.ShouldBe(ToolInvocationPipeline.ReasonIndeterminate);
        _connector.LastCall.ShouldBeNull();
        _audit.Events.ShouldHaveSingleItem().Outcome.ShouldBe(AuditOutcome.Indeterminate);
    }

    [Fact]
    public async Task Call_analyzer_failure_is_denied()
    {
        _analyzer.Throw = new InvalidOperationException("Bug");

        var result = await Create().InvokeAsync(TestData.Alice, "articles_query", TestData.EmptyArgs, CancellationToken.None);

        result.ShouldBeDenied().ReasonCode.ShouldBe(ToolInvocationPipeline.ReasonAnalyzerError);
        _connector.LastCall.ShouldBeNull();
    }

    [Fact]
    public async Task Call_connector_failure_returns_neutral_upstream_error()
    {
        _connector.Throw = new InvalidOperationException("Server=db01;Password=s3cret");

        var result = await Create().InvokeAsync(TestData.Alice, "articles_query", TestData.EmptyArgs, CancellationToken.None);

        var failed = result.ShouldBeUpstreamFailed();
        failed.Message.ShouldNotContain("db01");
        failed.Message.ShouldNotContain("s3cret");
        _audit.Events.ShouldHaveSingleItem().Outcome.ShouldBe(AuditOutcome.UpstreamFailed);
    }

    [Fact]
    public async Task Call_with_unregistered_connector_returns_upstream_error()
    {
        var result = await Create(TestData.Tool("articles_query", _analyzer, connector: "other")).InvokeAsync(TestData.Alice, "articles_query", TestData.EmptyArgs, CancellationToken.None);

        result.ShouldBeUpstreamFailed();
        _audit.Events.ShouldHaveSingleItem().ReasonCode.ShouldBe(ToolInvocationPipeline.ReasonConnectorMissing);
    }

    [Fact]
    public async Task Audit_failure_does_not_break_the_call()
    {
        _audit.Throw = new InvalidOperationException("Audit store full");

        var result = await Create().InvokeAsync(TestData.Alice, "articles_query", TestData.EmptyArgs, CancellationToken.None);

        result.ShouldBeSucceeded();
    }

    [Fact]
    public async Task Audit_records_who_what_and_how()
    {
        _fine = new Permit([TestData.NotDiscontinued]);
        Pdp.PolicyVersion = "sha256:abc";

        await Create().InvokeAsync(TestData.Alice, "articles_query", TestData.EmptyArgs, CancellationToken.None);

        var evt = _audit.Events.ShouldHaveSingleItem();
        evt.Operation.ShouldBe(AuditOperation.CallTool);
        evt.Outcome.ShouldBe(AuditOutcome.Permitted);
        evt.Issuer.ShouldBe(TestData.Alice.Issuer);
        evt.SubjectId.ShouldBe("alice");
        evt.ClientId.ShouldBe("mcp-client");
        evt.Tool.ShouldBe("articles_query");
        evt.Action.ShouldBe("article:list");
        evt.Attributes.ShouldBe(["Products.ProductName", "Products.UnitPrice"]);
        evt.AppliedConstraints.ShouldBe([TestData.NotDiscontinued]);
        evt.PolicyVersion.ShouldBe("sha256:abc");
        evt.CorrelationId.ShouldNotBeNullOrWhiteSpace();
    }

    [Fact]
    public async Task Audit_survives_failing_policy_version_lookup()
    {
        Pdp.ThrowOnVersion = new TimeoutException();

        var result = await Create().InvokeAsync(TestData.Alice, "articles_query", TestData.EmptyArgs, CancellationToken.None);

        result.ShouldBeSucceeded();
        _audit.Events.ShouldHaveSingleItem().PolicyVersion.ShouldBeNull();
    }

    [Fact]
    public async Task Caller_cancellation_is_not_turned_into_a_decision()
    {
        using var cts = new CancellationTokenSource();
        await cts.CancelAsync();
        Pdp.ThrowOnCheck = new OperationCanceledException(cts.Token);

        await Should.ThrowAsync<OperationCanceledException>(async () =>
            await Create().InvokeAsync(TestData.Alice, "articles_query", TestData.EmptyArgs, cts.Token));
    }
}
