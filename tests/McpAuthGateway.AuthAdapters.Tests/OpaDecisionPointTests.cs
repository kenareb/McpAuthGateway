using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Threading.Tasks;
using McpAuthGateway.AuthAdapters.Opa;
using McpAuthGateway.Core.Authorization;
using McpAuthGateway.Core.Identity;
using Microsoft.Extensions.Time.Testing;
using Shouldly;
using Xunit;

namespace McpAuthGateway.AuthAdapters.Tests;

/// <summary>The OPA adapter passes the port contract against a scripted OPA Data API.</summary>
public sealed class OpaDecisionPointContractTests : DecisionPointContract
{
    protected override string PermittedAction => "test:read";

    protected override Subject PermittedSubject { get; } = Subject("alice", "reader");

    protected override IAuthorizationDecisionPoint CreatePdp() => OpaDecisionPointTests.Create(OpaDecisionPointTests.ScriptedOpa()).Pdp;
}

public sealed class OpaDecisionPointTests
{
    private static readonly Subject Alice = new("https://idp.test/", "alice", null, "mcp-client", new HashSet<string> { "mcp:tools" }, new HashSet<string> { "reader" });

    private static readonly AuthorizationRequest Fine = AuthorizationRequest.Fine(
        Alice,
        "test:read",
        new ResourceRef("Products", null, null),
        [new AttributeRef("Products", "UnitPrice", AttributeUsage.Selected, "price:read")]);

    [Fact]
    public async Task Request_becomes_the_input_of_the_decision_rule()
    {
        var (pdp, opa) = Create(ScriptedOpa());

        (await pdp.CheckAsync(Fine, TestContext.Current.CancellationToken) is Permit).ShouldBeTrue();

        var request = opa.Requests.ShouldHaveSingleItem();
        request.Method.ShouldBe(HttpMethod.Post);
        request.PathAndQuery.ShouldBe("/v1/data/mcpgw/decision");
        var input = request.Body!.Value.GetProperty("input");
        input.GetProperty("subject").GetProperty("roles")[0].GetString().ShouldBe("reader");
        input.GetProperty("attributes")[0].GetProperty("action").GetString().ShouldBe("price:read");
        request.Body!.Value.GetRawText().ShouldNotContain("token", Case.Insensitive);
        request.Authorization.ShouldBeNull();
    }

    [Fact]
    public async Task Constraints_and_denied_attributes_are_read_from_the_result()
    {
        var (permitting, _) = Create(new FakeHttpServer(_ => FakeHttpServer.Json("""
            {"result":{"decision":"permit","constraints":[{"entity":"Products","predicate":{"property":"Discontinued","eq":false}}]}}
            """)));
        var (denying, _) = Create(new FakeHttpServer(_ => FakeHttpServer.Json("""
            {"result":{"decision":"deny","reason":"attribute_denied","deniedAttributes":[{"entity":"Products","property":"UnitPrice"}]}}
            """)));

        DecisionText.Of(await permitting.CheckAsync(Fine, TestContext.Current.CancellationToken)).ShouldBe("permit[Products: Discontinued Eq [false]]");
        DecisionText.Of(await denying.CheckAsync(Fine, TestContext.Current.CancellationToken)).ShouldBe("deny(attribute_denied)[Products.UnitPrice]");
    }

    [Theory]
    [InlineData("""{}""", "pdp_undefined")]
    [InlineData("""{"result":{"decision":"maybe"}}""", "pdp_indeterminate")]
    [InlineData("""{"result":true}""", "pdp_invalid_response")]
    [InlineData("""[]""", "pdp_undefined")]
    public async Task Unusable_results_are_indeterminate(string json, string error)
    {
        var (pdp, _) = Create(new FakeHttpServer(_ => FakeHttpServer.Json(json)));

        DecisionText.Of(await pdp.CheckAsync(Fine, TestContext.Current.CancellationToken)).ShouldBe($"indeterminate({error})");
    }

    [Fact]
    public async Task Server_errors_are_retried_then_indeterminate()
    {
        var (pdp, opa) = Create(new FakeHttpServer(_ => FakeHttpServer.Json("{}", HttpStatusCode.InternalServerError)));

        DecisionText.Of(await pdp.CheckAsync(Fine, TestContext.Current.CancellationToken)).ShouldBe("indeterminate(pdp_status_500)");
        opa.Requests.Count.ShouldBe(2);
    }

    [Fact]
    public async Task Batch_is_a_single_call_to_the_batch_rule()
    {
        var (pdp, opa) = Create(ScriptedOpa());

        var decisions = await pdp.CheckBatchAsync([Fine, Fine with { Action = "test:write" }, Fine], TestContext.Current.CancellationToken);

        decisions.Select(d => d is Permit).ShouldBe([true, false, true]);
        var request = opa.Requests.ShouldHaveSingleItem();
        request.PathAndQuery.ShouldBe("/v1/data/mcpgw/decisions");
        request.Body!.Value.GetProperty("input").GetProperty("requests").GetArrayLength().ShouldBe(3);
        (await pdp.CheckBatchAsync([], TestContext.Current.CancellationToken)).ShouldBeEmpty();
    }

    [Theory]
    [InlineData("""{"result":[{"decision":"permit"}]}""", "pdp_invalid_batch")]
    [InlineData("""{"result":{"decision":"permit"}}""", "pdp_invalid_batch")]
    [InlineData("""{}""", "pdp_undefined")]
    public async Task Batch_answers_of_the_wrong_shape_make_every_decision_indeterminate(string json, string error)
    {
        var (pdp, _) = Create(new FakeHttpServer(_ => FakeHttpServer.Json(json)));

        var decisions = await pdp.CheckBatchAsync([Fine, Fine], TestContext.Current.CancellationToken);

        decisions.Select(DecisionText.Of).ShouldBe([$"indeterminate({error})", $"indeterminate({error})"]);
    }

    [Fact]
    public async Task Without_a_batch_rule_requests_are_sent_one_by_one()
    {
        var (pdp, opa) = Create(ScriptedOpa(), o => o.BatchPath = "");

        var decisions = await pdp.CheckBatchAsync([Fine, Fine], TestContext.Current.CancellationToken);

        decisions.Count.ShouldBe(2);
        opa.Requests.Select(r => r.PathAndQuery).ShouldBe(["/v1/data/mcpgw/decision", "/v1/data/mcpgw/decision"]);
    }

    [Fact]
    public async Task Policy_version_is_read_from_its_rule_and_reused_for_the_refresh_interval()
    {
        var version = "v1";
        var time = new FakeTimeProvider();
        var (pdp, opa) = Create(new FakeHttpServer(_ => FakeHttpServer.Json(new { result = version })), time: time);

        (await pdp.GetPolicyVersionAsync(TestContext.Current.CancellationToken)).ShouldBe("v1");
        version = "v2";
        (await pdp.GetPolicyVersionAsync(TestContext.Current.CancellationToken)).ShouldBe("v1");
        time.Advance(TimeSpan.FromSeconds(6));
        (await pdp.GetPolicyVersionAsync(TestContext.Current.CancellationToken)).ShouldBe("v2");

        opa.Requests.Select(r => (r.Method.Method, r.PathAndQuery)).ShouldBe([("GET", "/v1/data/mcpgw/policy_version"), ("GET", "/v1/data/mcpgw/policy_version")]);
    }

    [Theory]
    [InlineData("""{}""")]
    [InlineData("""{"result":42}""")]
    public async Task Missing_policy_version_throws_so_the_cache_is_bypassed(string json)
    {
        var (pdp, _) = Create(new FakeHttpServer(_ => FakeHttpServer.Json(json)));

        await Should.ThrowAsync<InvalidOperationException>(() => pdp.GetPolicyVersionAsync(TestContext.Current.CancellationToken).AsTask());
    }

    [Fact]
    public async Task Without_a_version_rule_the_version_of_the_last_decision_is_used()
    {
        var (pdp, opa) = Create(new FakeHttpServer(_ => FakeHttpServer.Json("""{"result":{"decision":"permit","policyVersion":"v9"}}""")), o => o.PolicyVersionPath = "");

        (await pdp.GetPolicyVersionAsync(TestContext.Current.CancellationToken)).ShouldBeNull();
        await pdp.CheckAsync(Fine, TestContext.Current.CancellationToken);
        (await pdp.GetPolicyVersionAsync(TestContext.Current.CancellationToken)).ShouldBe("v9");
        opa.Requests.Count.ShouldBe(1);
    }

    [Fact]
    public async Task Base_url_may_carry_a_path_prefix()
    {
        var opa = ScriptedOpa();
        var pdp = new OpaDecisionPoint(new HttpClient(opa), new OpaDecisionPointOptions { BaseUrl = new Uri("http://opa.test/pdp") });

        await pdp.CheckAsync(Fine, TestContext.Current.CancellationToken);

        opa.Requests.ShouldHaveSingleItem().PathAndQuery.ShouldBe("/pdp/v1/data/mcpgw/decision");
    }

    [Theory]
    [InlineData("mcpgw/../system")]
    [InlineData("mcpgw//decision")]
    [InlineData("mcpgw/deci sion")]
    [InlineData("mcpgw/decision?x=1")]
    public void Rule_paths_are_validated(string path)
    {
        Should.Throw<InvalidOperationException>(() => Create(ScriptedOpa(), o => o.DecisionPath = path));
    }

    [Fact]
    public void Base_url_is_required()
    {
        Should.Throw<InvalidOperationException>(() => new OpaDecisionPoint(new HttpClient(ScriptedOpa()), new OpaDecisionPointOptions()));
    }

    /// <summary>Permits <c>test:read</c> for subject <c>alice</c>; answers the decision, batch and version rules.</summary>
    internal static FakeHttpServer ScriptedOpa() => new(request =>
    {
        static object Decide(System.Text.Json.JsonElement input) =>
            input.GetProperty("subject").GetProperty("id").GetString() == "alice" && input.GetProperty("action").GetString() == "test:read"
                ? new { decision = "permit", policyVersion = "v1" }
                : new { decision = "deny", reason = "action_denied", policyVersion = "v1" };

        return request.PathAndQuery switch
        {
            "/v1/data/mcpgw/policy_version" => FakeHttpServer.Json(new { result = "v1" }),
            "/v1/data/mcpgw/decisions" => FakeHttpServer.Json(new { result = request.Body!.Value.GetProperty("input").GetProperty("requests").EnumerateArray().Select(Decide).ToList() }),
            _ => FakeHttpServer.Json(new { result = Decide(request.Body!.Value.GetProperty("input")) }),
        };
    });

    internal static (OpaDecisionPoint Pdp, FakeHttpServer Opa) Create(FakeHttpServer opa, Action<OpaDecisionPointOptions>? configure = null, TimeProvider? time = null)
    {
        var options = new OpaDecisionPointOptions { BaseUrl = new Uri("http://opa.test/") };
        configure?.Invoke(options);
        return (new OpaDecisionPoint(new HttpClient(opa), options, time), opa);
    }
}
