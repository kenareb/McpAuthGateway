using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using System.Threading.Tasks;
using McpAuthGateway.AuthAdapters.InMemory;
using McpAuthGateway.Host.Mcp;
using McpAuthGateway.TestKit;
using McpAuthGateway.TestKit.Fakes;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using ModelContextProtocol.Client;
using ModelContextProtocol.Protocol;
using Shouldly;
using Xunit;

namespace McpAuthGateway.Host.IntegrationTests;

/// <summary>Security tests of plan section 13 against the full host with the demo policy.</summary>
public sealed class SecurityTests : IAsyncDisposable
{
    private readonly GatewayFactory _factory = new();
    private readonly CapturingLoggerProvider _logs = new();

    public SecurityTests()
    {
        _factory.Settings["Gateway:Authorization:Provider"] = InMemoryDecisionPoint.ProviderName;
        _factory.ConfigureServices.Add(s => s.AddSingleton<ILoggerProvider>(_logs));
    }

    [Fact]
    public async Task Incoming_token_never_reaches_the_downstream_service_logs_or_audit()
    {
        var token = GatewayFactory.Token(_factory.IssuerA, "bob", "sales");
        await using (var bob = await _factory.CreateMcpClientAsync(token))
        {
            (await CallAsync(bob, "articles_query", new() { ["filter"] = "ProductName eq 'Marker-4711'" })).IsError.ShouldNotBe(true);
            (await CallAsync(bob, "articles_query", new() { ["select"] = "*" })).IsError.ShouldBe(true);
        }

        _factory.Northwind.Requests.ShouldNotBeEmpty();
        _factory.Northwind.Requests.ShouldAllBe(r => r.Authorization == null);
        var signature = token[(token.LastIndexOf('.') + 1)..];
        var logs = _logs.Entries;
        logs.ShouldContain(e => e.Contains("Audit", StringComparison.Ordinal));
        logs.ShouldNotContain(e => e.Contains(signature, StringComparison.Ordinal));
        logs.ShouldNotContain(e => e.Contains("Marker-4711", StringComparison.Ordinal), "Filter values must not be logged.");
    }

    [Fact]
    public async Task Unknown_hidden_and_not_found_are_indistinguishable()
    {
        await using var carol = await _factory.CreateMcpClientAsync(GatewayFactory.Token(_factory.IssuerA, "carol", "viewer"));

        var answers = new[]
        {
            await CallAsync(carol, "no_such_tool", new()),
            await CallAsync(carol, "customers_query", new()),
            await CallAsync(carol, "customers_query", new() { ["unknown_argument"] = 1, ["top"] = 100000 }),
            await CallAsync(carol, "customer_get", new() { ["id"] = "not a key" }),
            await CallAsync(carol, "article_get", new() { ["id"] = 5 }),
            await CallAsync(carol, "article_get", new() { ["id"] = 999 }),
        };

        answers.ShouldAllBe(a => a.IsError == true);
        answers.Select(Text).Distinct().ShouldHaveSingleItem().ShouldBe(McpResultMapper.UnavailableMessage);
    }

    [Theory]
    [InlineData("carol", "viewer")]
    [InlineData("alice", "hr")]
    public async Task Expand_cannot_escalate_to_order_details(string user, string role)
    {
        await using var client = await _factory.CreateMcpClientAsync(GatewayFactory.Token(_factory.IssuerA, user, role));

        foreach (var expand in new[] { "Order_Details", "Order_Details($select=OrderID)" })
        {
            (await CallAsync(client, "articles_query", new() { ["select"] = "ProductName", ["expand"] = expand })).IsError.ShouldBe(true);
        }

        _factory.Northwind.Requests.ShouldBeEmpty();
    }

    [Fact]
    public async Task Next_link_to_a_foreign_host_fails_the_call()
    {
        _factory.Northwind.NextLinkBaseOverride = "http://evil.test/odata/";
        await using var bob = await _factory.CreateMcpClientAsync(GatewayFactory.Token(_factory.IssuerA, "bob", "sales"));

        var result = await CallAsync(bob, "articles_query", new() { ["select"] = "ProductID" });

        result.IsError.ShouldBe(true);
        Text(result).ShouldStartWith("The downstream call failed.");
        Text(result).ShouldNotContain("evil.test");
    }

    [Theory]
    [InlineData("""{"top":51}""")]
    [InlineData("""{"skip":10001}""")]
    [InlineData("""{"orderby":"ProductID,ProductName,Discontinued,QuantityPerUnit"}""")]
    [InlineData("""{"cursor":"not-a-cursor"}""")]
    [InlineData("""{"filter":"ProductName eq 'x' or ProductName eq 'x' or ProductName eq 'x' or ProductName eq 'x' or ProductName eq 'x' or ProductName eq 'x' or ProductName eq 'x' or ProductName eq 'x' or ProductName eq 'x' or ProductName eq 'x' or ProductName eq 'x' or ProductName eq 'x' or ProductName eq 'x' or ProductName eq 'x' or ProductName eq 'x' or ProductName eq 'x' or ProductName eq 'x'"}""")]
    [InlineData("""{"filter":"Discontinued eq false and ProductID gt 0","$filter":"x"}""")]
    [InlineData("""{"filter":"Order_Details/any(d: d/Quantity gt 5)"}""")]
    [InlineData("""{"filter":"@p eq 1"}""")]
    public async Task Limits_and_forbidden_constructs_are_rejected_before_any_downstream_call(string arguments)
    {
        await using var bob = await _factory.CreateMcpClientAsync(GatewayFactory.Token(_factory.IssuerA, "bob", "sales"));
        var args = JsonSerializer.Deserialize<Dictionary<string, JsonElement>>(arguments)!.ToDictionary(p => p.Key, p => (object?)p.Value);

        var result = await bob.CallToolAsync("articles_query", args, cancellationToken: TestContext.Current.CancellationToken);

        result.IsError.ShouldBe(true);
        _factory.Northwind.Requests.ShouldBeEmpty();
    }

    [Fact]
    public async Task Overlong_arguments_are_rejected()
    {
        await using var bob = await _factory.CreateMcpClientAsync(GatewayFactory.Token(_factory.IssuerA, "bob", "sales"));

        var result = await CallAsync(bob, "articles_query", new() { ["filter"] = "ProductName eq '" + new string('a', 3000) + "'" });

        result.IsError.ShouldBe(true);
        Text(result).ShouldStartWith("Invalid arguments:");
        _factory.Northwind.Requests.ShouldBeEmpty();
    }

    [Fact]
    public async Task Rate_limit_applies_per_subject()
    {
        _factory.Settings["Gateway:RateLimit:PermitLimit"] = "3";
        using var http = _factory.CreateClient();
        var bob = GatewayFactory.Token(_factory.IssuerA, "bob", "sales");
        var carol = GatewayFactory.Token(_factory.IssuerA, "carol", "viewer");

        var statuses = new List<HttpStatusCode>();
        for (var i = 0; i < 4; i++)
        {
            statuses.Add(await PostAsync(http, bob));
        }

        statuses.Take(3).ShouldAllBe(s => s != HttpStatusCode.TooManyRequests);
        statuses[3].ShouldBe(HttpStatusCode.TooManyRequests);
        (await PostAsync(http, carol)).ShouldNotBe(HttpStatusCode.TooManyRequests);
    }

    // The limiter runs after authentication: requests without a valid token are rejected with 401 before it (and before
    // any PDP or downstream call), and they do not use up the budget of a real subject.
    [Fact]
    public async Task Requests_without_a_valid_token_get_401_before_the_rate_limit()
    {
        _factory.Settings["Gateway:RateLimit:PermitLimit"] = "1";
        using var http = _factory.CreateClient();
        var forged = _factory.IssuerA.CreateToken(GatewayFactory.Audience, new Dictionary<string, object> { ["sub"] = "bob", ["azp"] = "mcp-client" }, signingKeyOverride: _factory.Untrusted.Key);

        var statuses = new List<HttpStatusCode>();
        foreach (var token in new[] { "garbage", forged, "garbage", forged })
        {
            statuses.Add(await PostAsync(http, token));
        }

        statuses.ShouldAllBe(s => s == HttpStatusCode.Unauthorized);
        _factory.Pdp.Requests.ShouldBeEmpty();
        (await PostAsync(http, GatewayFactory.Token(_factory.IssuerA, "bob", "sales"))).ShouldNotBe(HttpStatusCode.TooManyRequests);
    }

    [Fact]
    public async Task Downstream_circuit_breaker_stops_calling_a_failing_service()
    {
        _factory.Northwind.FailWithStatus = 503;
        await using var bob = await _factory.CreateMcpClientAsync(GatewayFactory.Token(_factory.IssuerA, "bob", "sales"));

        const int calls = 12;
        for (var i = 0; i < calls; i++)
        {
            var result = await CallAsync(bob, "articles_query", new() { ["select"] = "ProductID" });
            result.IsError.ShouldBe(true);
            Text(result).ShouldStartWith("The downstream call failed.");
        }

        // One retry per call while closed; once open, calls fail without reaching the service.
        _factory.Northwind.Requests.Count.ShouldBeLessThan(calls * 2);
    }

    [Fact]
    public async Task Pdp_circuit_breaker_stops_calling_a_failing_pdp()
    {
        _factory.Settings["Gateway:Authorization:Provider"] = FakeDecisionPoint.ProviderName;
        _factory.Settings["Gateway:Authorization:CircuitBreakerFailures"] = "3";
        _factory.Pdp.Throw = new InvalidOperationException("PDP down");
        await using var bob = await _factory.CreateMcpClientAsync(GatewayFactory.Token(_factory.IssuerA, "bob", "sales"));

        for (var i = 0; i < 6; i++)
        {
            (await CallAsync(bob, "articles_query", new())).IsError.ShouldBe(true);
        }


        _factory.Pdp.Requests.Count.ShouldBe(3);
    }

    public async ValueTask DisposeAsync() => await _factory.DisposeAsync();

    private static async Task<HttpStatusCode> PostAsync(HttpClient http, string token)
    {
        using var request = new HttpRequestMessage(HttpMethod.Post, "/mcp")
        {
            Content = new StringContent("""{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}""", Encoding.UTF8, "application/json"),
        };
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        request.Headers.Accept.ParseAdd("application/json");
        request.Headers.Accept.ParseAdd("text/event-stream");
        using var response = await http.SendAsync(request, TestContext.Current.CancellationToken);
        return response.StatusCode;
    }

    private static async Task<CallToolResult> CallAsync(McpClient client, string tool, Dictionary<string, object> arguments) =>
        await client.CallToolAsync(
            tool,
            arguments.ToDictionary(p => p.Key, p => (object?)JsonSerializer.SerializeToElement(p.Value)),
            cancellationToken: TestContext.Current.CancellationToken);

    private static string Text(CallToolResult result) => string.Concat(result.Content.OfType<TextContentBlock>().Select(b => b.Text));
}
