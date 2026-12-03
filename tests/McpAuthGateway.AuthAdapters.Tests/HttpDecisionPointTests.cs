using System;
using System.Collections.Generic;
using System.Net;
using System.Net.Http;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using McpAuthGateway.AuthAdapters.Template;
using McpAuthGateway.Core.Authorization;
using McpAuthGateway.Core.Identity;
using Shouldly;
using Xunit;

namespace McpAuthGateway.AuthAdapters.Tests;

/// <summary>The template adapter passes the port contract against a scripted PDP endpoint.</summary>
public sealed class HttpDecisionPointContractTests : DecisionPointContract
{
    protected override string PermittedAction => "test:read";

    protected override Subject PermittedSubject { get; } = Subject("alice", "reader");

    protected override IAuthorizationDecisionPoint CreatePdp() => HttpDecisionPointTests.Create(new ScriptedPdp(body =>
    {
        var permitted = body.GetProperty("subject").GetProperty("id").GetString() == "alice"
            && body.GetProperty("action").GetString() == "test:read";
        return Answer(HttpStatusCode.OK, permitted
            ? """{"decision":"permit","policyVersion":"v1"}"""
            : """{"decision":"deny","reason":"no_role","policyVersion":"v1"}""");
    }));

    internal static HttpResponseMessage Answer(HttpStatusCode status, string json) =>
        new(status) { Content = new StringContent(json, Encoding.UTF8, "application/json") };
}

public sealed class HttpDecisionPointTests
{
    private static readonly Subject Alice = new("https://idp.test/", "alice", null, "mcp-client", new HashSet<string> { "mcp:tools" }, new HashSet<string> { "reader" });

    private static readonly AuthorizationRequest Fine = AuthorizationRequest.Fine(
        Alice,
        "article:list",
        new ResourceRef("Products", null, null),
        [new AttributeRef("Products", "ProductName", AttributeUsage.Selected, "article:list"), new AttributeRef("Products", "UnitPrice", AttributeUsage.Filtered, "price:read")]);

    [Fact]
    public async Task Sends_only_subject_attributes_action_resource_and_attribute_names()
    {
        var pdp = new ScriptedPdp(_ => HttpDecisionPointContractTests.Answer(HttpStatusCode.OK, """{"decision":"permit"}"""));

        await Create(pdp).CheckAsync(Fine, TestContext.Current.CancellationToken);

        var body = pdp.Bodies.ShouldHaveSingleItem();
        body.GetProperty("subject").GetProperty("roles")[0].GetString().ShouldBe("reader");
        body.GetProperty("resource").GetProperty("type").GetString().ShouldBe("Products");
        body.GetProperty("attributes")[1].GetProperty("action").GetString().ShouldBe("price:read");
        body.GetRawText().ShouldNotContain("token", Case.Insensitive);
    }

    [Fact]
    public async Task Permit_carries_the_row_constraints()
    {
        var pdp = new ScriptedPdp(_ => HttpDecisionPointContractTests.Answer(HttpStatusCode.OK, """
            {"decision":"permit","policyVersion":"v7","constraints":[
              {"entity":"Products","predicate":{"and":[{"property":"Discontinued","eq":false},{"not":{"property":"CategoryID","in":[1,2]}}]}},
              {"entity":"Employees","predicate":{"or":[{"property":"Country","ne":"UK"},{"property":"Region","eq":null}]}}]}
            """));
        var adapter = Create(pdp);

        var decision = await adapter.CheckAsync(Fine, TestContext.Current.CancellationToken);

        var permit = decision is Permit p ? p : throw new InvalidOperationException(decision.ToString());
        permit.Constraints.Count.ShouldBe(2);
        permit.Constraints[0].EntityType.ShouldBe("Products");
        (permit.Constraints[0].Predicate is AndPredicate).ShouldBeTrue();
        (permit.Constraints[1].Predicate is OrPredicate).ShouldBeTrue();
        (await adapter.GetPolicyVersionAsync(TestContext.Current.CancellationToken)).ShouldBe("v7");
    }

    [Theory]
    [InlineData("""{"decision":"permit","constraints":{}}""")]
    [InlineData("""{"decision":"permit","constraints":[{"entity":"Products"}]}""")]
    [InlineData("""{"decision":"permit","constraints":[{"entity":"Products","predicate":{"property":"X","gt":1}}]}""")]
    [InlineData("""{"decision":"permit","constraints":[{"entity":"Products","predicate":{"and":[]}}]}""")]
    [InlineData("""{"decision":"permit","constraints":[{"entity":"Products","predicate":{"property":"X","in":[{}]}}]}""")]
    [InlineData("""{"decision":"permit","constraints":[{"entity":"Products","predicate":{"not":{"not":{"not":{"not":{"not":{"not":{"not":{"not":{"not":{"property":"X","eq":1}}}}}}}}}}}]}""")]
    [InlineData("""{"decision":"maybe"}""")]
    [InlineData("""{"decision":"indeterminate"}""")]
    [InlineData("""{"result":"permit"}""")]
    [InlineData("""[]""")]
    [InlineData("""not json""")]
    public async Task Unusable_answers_are_indeterminate(string json)
    {
        var pdp = new ScriptedPdp(_ => HttpDecisionPointContractTests.Answer(HttpStatusCode.OK, json));

        (await Create(pdp).CheckAsync(Fine, TestContext.Current.CancellationToken) is Indeterminate).ShouldBeTrue();
    }

    [Fact]
    public async Task Deny_reports_only_requested_attributes()
    {
        var pdp = new ScriptedPdp(_ => HttpDecisionPointContractTests.Answer(HttpStatusCode.OK, """
            {"decision":"deny","reason":"price","deniedAttributes":[{"entity":"Products","property":"UnitPrice"},{"entity":"Employees","property":"Salary"},{"entity":1}]}
            """));

        var decision = await Create(pdp).CheckAsync(Fine, TestContext.Current.CancellationToken);

        var deny = decision is Deny d ? d : throw new InvalidOperationException(decision.ToString());
        deny.ReasonCode.ShouldBe("price");
        deny.DeniedAttributes.ShouldHaveSingleItem().Property.ShouldBe("UnitPrice");
    }

    [Fact]
    public async Task Transient_failures_are_retried_once_then_indeterminate()
    {
        var calls = 0;
        var recovering = new ScriptedPdp(_ => Interlocked.Increment(ref calls) == 1
            ? HttpDecisionPointContractTests.Answer(HttpStatusCode.ServiceUnavailable, "{}")
            : HttpDecisionPointContractTests.Answer(HttpStatusCode.OK, """{"decision":"permit"}"""));
        var down = new ScriptedPdp(_ => HttpDecisionPointContractTests.Answer(HttpStatusCode.InternalServerError, "{}"));
        var unreachable = new ScriptedPdp(_ => throw new HttpRequestException("refused"));
        var forbidden = new ScriptedPdp(_ => HttpDecisionPointContractTests.Answer(HttpStatusCode.Forbidden, "{}"));

        (await Create(recovering).CheckAsync(Fine, TestContext.Current.CancellationToken) is Permit).ShouldBeTrue();
        (await Create(down).CheckAsync(Fine, TestContext.Current.CancellationToken) is Indeterminate).ShouldBeTrue();
        down.Bodies.Count.ShouldBe(2);
        (await Create(unreachable).CheckAsync(Fine, TestContext.Current.CancellationToken) is Indeterminate).ShouldBeTrue();
        unreachable.Bodies.Count.ShouldBe(2);
        (await Create(forbidden).CheckAsync(Fine, TestContext.Current.CancellationToken) is Indeterminate).ShouldBeTrue();
        forbidden.Bodies.Count.ShouldBe(1);
    }

    [Fact]
    public async Task Missing_endpoint_is_a_configuration_error()
    {
        var adapter = new HttpDecisionPoint(new HttpClient(new ScriptedPdp(_ => throw new InvalidOperationException())), new HttpDecisionPointOptions());

        await Should.ThrowAsync<InvalidOperationException>(() => adapter.CheckAsync(Fine, TestContext.Current.CancellationToken).AsTask());
    }

    internal static HttpDecisionPoint Create(ScriptedPdp pdp) =>
        new(new HttpClient(pdp), new HttpDecisionPointOptions { Endpoint = new Uri("http://pdp.test/v1/decisions") });
}

/// <summary>PDP endpoint whose answer is computed from the request body.</summary>
internal sealed class ScriptedPdp(Func<JsonElement, HttpResponseMessage> answer) : HttpMessageHandler
{
    public List<JsonElement> Bodies { get; } = [];

    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        var body = JsonElement.Parse(await request.Content!.ReadAsStringAsync(cancellationToken));
        lock (Bodies)
        {
            Bodies.Add(body);
        }

        return answer(body);
    }
}
