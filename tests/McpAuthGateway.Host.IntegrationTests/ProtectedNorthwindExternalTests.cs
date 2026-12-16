using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using System.Threading.Tasks;
using McpAuthGateway.ApiConnectors.Northwind;
using McpAuthGateway.AuthAdapters.InMemory;
using McpAuthGateway.IdentityAdapters.Keycloak;
using McpAuthGateway.TestKit;
using Microsoft.Extensions.DependencyInjection;
using ModelContextProtocol.Client;
using ModelContextProtocol.Protocol;
using Shouldly;
using Xunit;

namespace McpAuthGateway.Host.IntegrationTests;

/// <summary>
/// The Compose profile <c>protected</c> end to end: Keycloak, OPA, the protected gateway instance and the Northwind
/// service that checks tokens and rights itself. Runs only when <c>MCPGW_PROTECTED_URL</c>, <c>MCPGW_PUBLIC_URL</c>,
/// <c>MCPGW_NORTHWIND_API_URL</c>, <c>MCPGW_PROTECTED_CLIENT_SECRET</c> and the Keycloak variables are set.
/// </summary>
[Trait("Category", "External")]
public sealed class ProtectedNorthwindExternalTests
{
    private const string Audience = "http://localhost:8089/mcp";
    private const string ProtectedClient = "mcp-client-protected";
    private static readonly string? ProtectedUrl = Environment.GetEnvironmentVariable("MCPGW_PROTECTED_URL");
    private static readonly string? PublicUrl = Environment.GetEnvironmentVariable("MCPGW_PUBLIC_URL");
    private static readonly string? ServiceUrl = Environment.GetEnvironmentVariable("MCPGW_NORTHWIND_API_URL");
    private static readonly string? ClientSecret = Environment.GetEnvironmentVariable("MCPGW_PROTECTED_CLIENT_SECRET");

    public ProtectedNorthwindExternalTests() =>
        Assert.SkipWhen(
            KeycloakDemo.IsMissing || new[] { ProtectedUrl, PublicUrl, ServiceUrl, ClientSecret }.Any(string.IsNullOrEmpty),
            "The variables for the Compose profile 'protected' are not set.");

    [Fact]
    public async Task ExchangedToken_GivesTheUserTheirRows()
    {
        (await LastNamesAsync("alice")).Count.ShouldBe(9);
        (await LastNamesAsync("dave")).ShouldBe(["Buchanan", "Suyama", "King", "Dodsworth"]);
    }

    [Fact]
    public async Task PagingExpandAndSingleEntities_WorkAgainstTheService()
    {
        await using var bob = await ConnectAsync("bob");

        var articles = Json(await CallAsync(bob, "articles_query", new() { ["filter"] = "ProductID eq 1", ["select"] = "ProductName,UnitPrice", ["expand"] = "Order_Details" }));
        articles.GetProperty("items")[0].GetProperty("Order_Details").GetArrayLength().ShouldBe(2);

        var customer = await CallAsync(bob, "customer_get", new() { ["id"] = "ALFKI" });
        customer.IsError.ShouldNotBe(true, Text(customer));
        Text(customer).ShouldContain("Alfreds Futterkiste");
    }

    [Fact]
    public async Task Tokens_AreOnlyValidForTheirOwnGateway()
    {
        var forPublic = await KeycloakDemo.TokenAsync("alice");
        var forProtected = await KeycloakDemo.TokenAsync("alice", ProtectedClient);

        (await InitializeAsync(PublicUrl!, forPublic)).ShouldBe(HttpStatusCode.OK);
        (await InitializeAsync(ProtectedUrl!, forProtected)).ShouldBe(HttpStatusCode.OK);
        (await InitializeAsync(PublicUrl!, forProtected)).ShouldBe(HttpStatusCode.Unauthorized);
        (await InitializeAsync(ProtectedUrl!, forPublic)).ShouldBe(HttpStatusCode.Unauthorized);
    }

    [Fact]
    public async Task Service_RefusesTheUsersOwnToken()
    {
        using var http = new HttpClient();
        http.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", await KeycloakDemo.TokenAsync("alice", ProtectedClient));

        using var response = await http.GetAsync(new Uri($"{ServiceUrl}Employees"), TestContext.Current.CancellationToken);

        response.StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
    }

    /// <summary>
    /// A gateway with a wrong policy, in-process against the real service: it neither adds dave's row filter nor
    /// refuses carol. The service asks OPA itself, so dave still gets only UK rows and carol nothing.
    /// </summary>
    [Fact]
    public async Task FaultyGateway_IsCaughtByTheService()
    {
        await using var gateway = InProcessGateway("TokenExchange");
        await using var dave = await gateway.CreateMcpClientAsync(await KeycloakDemo.TokenAsync("dave", ProtectedClient));
        await using var carol = await gateway.CreateMcpClientAsync(await KeycloakDemo.TokenAsync("carol", ProtectedClient));

        var employees = await CallAsync(dave, "employees_query", new() { ["select"] = "LastName,Country" });
        Json(employees).GetProperty("items").EnumerateArray().Select(e => e.GetProperty("Country").GetString()).ShouldBe(["UK", "UK", "UK", "UK"]);

        (await CallAsync(carol, "employees_query", new() { ["select"] = "LastName" })).IsError.ShouldBe(true);
    }

    [Fact]
    public async Task WithoutTokenExchange_TheServiceRefuses()
    {
        await using var gateway = InProcessGateway("None");
        await using var dave = await gateway.CreateMcpClientAsync(await KeycloakDemo.TokenAsync("dave", ProtectedClient));

        (await CallAsync(dave, "employees_query", new() { ["select"] = "LastName" })).IsError.ShouldBe(true);
    }

    private static GatewayFactory InProcessGateway(string credential)
    {
        var factory = new GatewayFactory();
        factory.AddProvider(0, "keycloak", KeycloakIdentityProfile.ProfileType, KeycloakDemo.Issuer);
        factory.Settings["Gateway:Identity:Providers:0:RequireHttpsMetadata"] = "false";
        factory.Settings["Gateway:CanonicalUri"] = Audience;
        factory.Settings["Gateway:Authorization:Provider"] = InMemoryDecisionPoint.ProviderName;
        factory.Settings["Gateway:Authorization:InMemory:PolicyFile"] = Path.Combine(AppContext.BaseDirectory, "faulty-gateway-policy.json");
        factory.Settings["Gateway:DownstreamAuth:TokenEndpoint"] = KeycloakDemo.TokenEndpoint;
        factory.Settings["Gateway:DownstreamAuth:ClientId"] = Audience;
        factory.Settings["Gateway:DownstreamAuth:ClientSecret"] = ClientSecret;
        factory.Settings["Gateway:Connectors:Northwind:BaseUrl"] = ServiceUrl;
        factory.Settings["Gateway:Connectors:Northwind:Credential"] = credential;
        factory.Settings["Gateway:Connectors:Northwind:DownstreamToken:Audience"] = "northwind-api";
        factory.Settings["Gateway:Connectors:Northwind:DownstreamToken:Scopes:0"] = "odata.read";
        factory.ConfigureServices.Add(services =>
        {
            // The real service and the real token endpoint instead of the TestKit's fakes.
            services.AddHttpClient(NorthwindModel.ConnectorName).ConfigurePrimaryHttpMessageHandler(() => new SocketsHttpHandler());
            services.AddHttpClient("token-endpoint").ConfigurePrimaryHttpMessageHandler(() => new SocketsHttpHandler());
        });
        return factory;
    }

    private static async Task<McpClient> ConnectAsync(string user)
    {
        var http = new HttpClient();
        http.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", await KeycloakDemo.TokenAsync(user, ProtectedClient));
        var transport = new HttpClientTransport(
            new HttpClientTransportOptions { Endpoint = new Uri(ProtectedUrl!), TransportMode = HttpTransportMode.StreamableHttp },
            http,
            loggerFactory: null,
            ownsHttpClient: true);
        return await McpClient.CreateAsync(transport, cancellationToken: TestContext.Current.CancellationToken);
    }

    /// <summary>All pages of <c>employees_query</c>; the service returns five rows per page.</summary>
    private static async Task<List<string>> LastNamesAsync(string user)
    {
        await using var client = await ConnectAsync(user);
        var names = new List<string>();
        string? cursor = null;
        do
        {
            var arguments = new Dictionary<string, object?> { ["select"] = "LastName" };
            if (cursor is not null)
            {
                arguments["cursor"] = cursor;
            }

            var page = Json(await CallAsync(client, "employees_query", arguments));
            names.AddRange(page.GetProperty("items").EnumerateArray().Select(e => e.GetProperty("LastName").GetString()!));
            cursor = page.TryGetProperty("cursor", out var next) ? next.GetString() : null;
        }
        while (cursor is not null && names.Count < 100);
        return names;
    }

    private static async Task<HttpStatusCode> InitializeAsync(string url, string token)
    {
        using var http = new HttpClient();
        using var request = new HttpRequestMessage(HttpMethod.Post, new Uri(url));
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        request.Headers.Accept.ParseAdd("application/json");
        request.Headers.Accept.ParseAdd("text/event-stream");
        request.Content = new StringContent(
            """{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"test","version":"1.0"}}}""",
            Encoding.UTF8,
            "application/json");
        using var response = await http.SendAsync(request, TestContext.Current.CancellationToken);
        return response.StatusCode;
    }

    private static async Task<CallToolResult> CallAsync(McpClient client, string tool, Dictionary<string, object?> arguments) =>
        await client.CallToolAsync(tool, arguments, cancellationToken: TestContext.Current.CancellationToken);

    private static string Text(CallToolResult result) => string.Concat(result.Content.OfType<TextContentBlock>().Select(b => b.Text));

    private static JsonElement Json(CallToolResult result)
    {
        result.IsError.ShouldNotBe(true, Text(result));
        return JsonSerializer.Deserialize<JsonElement>(Text(result));
    }
}
