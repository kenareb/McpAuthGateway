using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Text.Json;
using System.Threading.Tasks;
using McpAuthGateway.AuthAdapters.InMemory;
using McpAuthGateway.IdentityAdapters.TokenExchange;
using McpAuthGateway.TestKit;
using McpAuthGateway.TestKit.Identity;
using ModelContextProtocol.Protocol;
using Shouldly;
using Xunit;

namespace McpAuthGateway.Host.IntegrationTests;

/// <summary>
/// Scenario 9 (plan section 13): mode <c>TokenExchange</c> against the protected fake service. The service accepts only
/// tokens with its own audience and scope, so the incoming token is useless there; query rewriting stays active.
/// </summary>
public sealed class TokenExchangeScenarioTests : IAsyncDisposable
{
    private const string DownstreamAudience = "northwind-api";
    private const string DownstreamScope = "odata.read";

    private readonly GatewayFactory _factory = new();

    public TokenExchangeScenarioTests()
    {
        _factory.Settings["Gateway:Authorization:Provider"] = InMemoryDecisionPoint.ProviderName;
        _factory.Settings["Gateway:Connectors:Northwind:Credential"] = "TokenExchange";
        _factory.Settings["Gateway:Connectors:Northwind:DownstreamToken:Audience"] = DownstreamAudience;
        _factory.Settings["Gateway:Connectors:Northwind:DownstreamToken:Scopes:0"] = DownstreamScope;
        _factory.Northwind.Authorize = DownstreamTokenCheck.Require(_factory.IssuerA, DownstreamAudience, DownstreamScope);
    }

    [Fact]
    public async Task Scenario9_Call_succeeds_with_the_exchanged_token()
    {
        var incoming = GatewayFactory.Token(_factory.IssuerA, "bob", "sales");
        await using var client = await _factory.CreateMcpClientAsync(incoming);

        var result = await CallAsync(client, "articles_query", new() { ["select"] = "ProductName,UnitPrice" });

        result.IsError.ShouldNotBe(true, Text(result));
        var exchange = _factory.TokenEndpoint.Requests.ShouldHaveSingleItem();
        exchange.Form["grant_type"].ShouldBe(Rfc8693TokenExchangeClient.GrantType);
        exchange.Form["subject_token"].ShouldBe(incoming);
        exchange.Form["audience"].ShouldBe(DownstreamAudience);
        exchange.Form["scope"].ShouldBe(DownstreamScope);

        var downstream = _factory.Northwind.Requests.ShouldHaveSingleItem();
        downstream.Authorization.ShouldNotBeNull();
        downstream.Authorization.ShouldNotContain(incoming);
        var exchanged = await _factory.IssuerA.ToPrincipalAsync(downstream.Authorization["Bearer ".Length..], DownstreamAudience);
        exchanged.FindFirst("sub")!.Value.ShouldBe("bob");
    }

    [Fact]
    public async Task Scenario9_Service_refuses_the_incoming_token_sent_directly()
    {
        var incoming = GatewayFactory.Token(_factory.IssuerA, "bob", "sales");
        using var http = _factory.Northwind.CreateClient();
        using var request = new HttpRequestMessage(HttpMethod.Get, "Products?$select=ProductName");
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", incoming);

        using var response = await http.SendAsync(request, TestContext.Current.CancellationToken);

        response.StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
    }

    [Fact]
    public async Task Exchanged_tokens_are_cached_per_user()
    {
        await using var bob = await _factory.CreateMcpClientAsync(GatewayFactory.Token(_factory.IssuerA, "bob", "sales"));
        await using var carol = await _factory.CreateMcpClientAsync(GatewayFactory.Token(_factory.IssuerA, "carol", "viewer"));

        foreach (var client in new[] { bob, bob, carol })
        {
            (await CallAsync(client, "articles_query", new() { ["select"] = "ProductName" })).IsError.ShouldNotBe(true);
        }

        _factory.TokenEndpoint.Requests.Count.ShouldBe(2);
    }

    [Fact]
    public async Task Query_rewriting_stays_active_in_token_exchange_mode()
    {
        await using var carol = await _factory.CreateMcpClientAsync(GatewayFactory.Token(_factory.IssuerA, "carol", "viewer"));

        var result = await CallAsync(carol, "articles_query", new() { ["filter"] = "Discontinued eq true or ProductID gt 0", ["select"] = "ProductID,Discontinued" });

        result.IsError.ShouldNotBe(true, Text(result));
        _factory.Northwind.Requests.ShouldHaveSingleItem().Options["$filter"].ShouldBe("(Discontinued eq true or ProductID gt 0) and Discontinued eq false");
    }

    [Fact]
    public async Task Failed_exchange_fails_closed_without_downstream_call()
    {
        _factory.TokenEndpoint.FailWith = "invalid_grant";
        await using var bob = await _factory.CreateMcpClientAsync(GatewayFactory.Token(_factory.IssuerA, "bob", "sales"));

        var result = await CallAsync(bob, "articles_query", new() { ["select"] = "ProductName" });

        result.IsError.ShouldBe(true);
        Text(result).ShouldNotContain("invalid_grant");
        _factory.Northwind.Requests.ShouldBeEmpty();
    }

    [Fact]
    public async Task Denied_calls_never_trigger_an_exchange()
    {
        await using var carol = await _factory.CreateMcpClientAsync(GatewayFactory.Token(_factory.IssuerA, "carol", "viewer"));

        var result = await CallAsync(carol, "articles_query", new() { ["select"] = "UnitPrice" });

        result.IsError.ShouldBe(true);
        _factory.TokenEndpoint.Requests.ShouldBeEmpty();
    }

    [Fact]
    public async Task Client_credentials_mode_sends_the_gateway_identity()
    {
        _factory.Settings["Gateway:Connectors:Northwind:Credential"] = "ClientCredentials";
        await using var bob = await _factory.CreateMcpClientAsync(GatewayFactory.Token(_factory.IssuerA, "bob", "sales"));

        var result = await CallAsync(bob, "articles_query", new() { ["select"] = "ProductName" });

        result.IsError.ShouldNotBe(true, Text(result));
        _factory.TokenEndpoint.Requests.ShouldHaveSingleItem().Form["grant_type"].ShouldBe("client_credentials");
        var token = _factory.Northwind.Requests.ShouldHaveSingleItem().Authorization!["Bearer ".Length..];
        (await _factory.IssuerA.ToPrincipalAsync(token, DownstreamAudience)).FindFirst("sub")!.Value.ShouldBe("service-account-gateway");
    }

    public async ValueTask DisposeAsync() => await _factory.DisposeAsync();

    private static async Task<CallToolResult> CallAsync(ModelContextProtocol.Client.McpClient client, string tool, Dictionary<string, object> arguments) =>
        await client.CallToolAsync(
            tool,
            arguments.ToDictionary(p => p.Key, p => (object?)JsonSerializer.SerializeToElement(p.Value)),
            cancellationToken: TestContext.Current.CancellationToken);

    private static string Text(CallToolResult result) => string.Concat(result.Content.OfType<TextContentBlock>().Select(b => b.Text));
}
