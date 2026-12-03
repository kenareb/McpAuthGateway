using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Threading.Tasks;
using McpAuthGateway.AuthAdapters.InMemory;
using McpAuthGateway.Host.Mcp;
using McpAuthGateway.IdentityAdapters.Auth0;
using McpAuthGateway.IdentityAdapters.Keycloak;
using McpAuthGateway.TestKit;
using ModelContextProtocol.Client;
using ModelContextProtocol.Protocol;
using Shouldly;
using Xunit;

namespace McpAuthGateway.Host.IntegrationTests;

/// <summary>Scenarios 1–8 with Keycloak-shaped tokens (issuer A, realm roles).</summary>
public sealed class KeycloakNorthwindScenarioTests : NorthwindScenarioTests
{
    protected override string CreateToken(string user, string[] roles) =>
        Factory.IssuerA.CreateKeycloakToken(GatewayFactory.Audience, user, "mcp-client", roles);
}

/// <summary>Scenarios 1–8 with Auth0-shaped tokens (issuer B, namespaced roles claim).</summary>
public sealed class Auth0NorthwindScenarioTests : NorthwindScenarioTests
{
    protected override string CreateToken(string user, string[] roles) =>
        Factory.IssuerB.CreateAuth0Token(GatewayFactory.Audience, user, "mcp-client", roles, Auth0RolesClaim);
}

/// <summary>
/// Demo scenarios 1–8 (plan section 13) end to end: MCP client → gateway → InMemory PDP with the demo policy →
/// fake Northwind service. Derived classes run them with the token shape of each identity provider (scenario 5).
/// </summary>
public abstract class NorthwindScenarioTests : IAsyncDisposable
{
    protected const string Auth0RolesClaim = "https://mcp-gateway.example.com/roles";
    private static readonly string[] EmployeeTools = ["employees_query", "employee_get"];
    private static readonly string[] CustomerTools = ["customers_query", "customer_get"];

    protected NorthwindScenarioTests()
    {
        Factory.AddProvider(0, "keycloak", KeycloakIdentityProfile.ProfileType, Factory.IssuerA.Issuer);
        Factory.AddProvider(1, "auth0", Auth0IdentityProfile.ProfileType, Factory.IssuerB.Issuer);
        Factory.Settings["Gateway:Identity:Providers:1:RoleClaim"] = Auth0RolesClaim;
        Factory.Settings["Gateway:Authorization:Provider"] = InMemoryDecisionPoint.ProviderName;
        Factory.Settings["Gateway:ExposeDeniedAttributes"] = "true";
    }

    protected GatewayFactory Factory { get; } = new();

    [Fact]
    public async Task Scenario1_Viewer_SeesArticlesWithoutPrices_PriceSelectAndFilterAreDenied()
    {
        await using var carol = await ClientAsync("carol", "viewer");

        (await ToolNamesAsync(carol)).ShouldBe(["articles_query", "article_get"], ignoreOrder: true);
        var items = await AllItemsAsync(carol, "articles_query", new JsonObject());
        items.ShouldNotBeEmpty();
        items.ShouldAllBe(i => !Has(i, "UnitPrice"));

        foreach (var args in new[] { new JsonObject { ["select"] = "ProductName,UnitPrice" }, new JsonObject { ["filter"] = "UnitPrice gt 50" } })
        {
            var denied = await CallAsync(carol, "articles_query", args);
            denied.IsError.ShouldBe(true);
            Text(denied).ShouldContain("Products.UnitPrice");
        }
    }

    [Fact]
    public async Task Scenario2_Sales_GetsPricesAndOrderDetails()
    {
        await using var bob = await ClientAsync("bob", "sales");

        var items = await AllItemsAsync(bob, "articles_query", new JsonObject { ["filter"] = "ProductID eq 1", ["select"] = "ProductName,UnitPrice", ["expand"] = "Order_Details" });

        var chai = items.ShouldHaveSingleItem();
        chai.GetProperty("UnitPrice").GetDecimal().ShouldBe(18.00m);
        chai.GetProperty("Order_Details").GetArrayLength().ShouldBe(2);
    }

    [Fact]
    public async Task Scenario3_DomainsAreSeparated()
    {
        await using var alice = await ClientAsync("alice", "hr");
        await using var bob = await ClientAsync("bob", "sales");
        await using var dave = await ClientAsync("dave", "hr_uk");
        await using var carol = await ClientAsync("carol", "viewer");

        (await AllItemsAsync(alice, "employees_query", new JsonObject { ["select"] = "FirstName,BirthDate" }))
            .ShouldAllBe(i => Has(i, "BirthDate"));

        var bobTools = await ToolNamesAsync(bob);
        bobTools.ShouldNotContain(t => EmployeeTools.Contains(t));
        bobTools.ShouldContain("customers_query");
        (await AllItemsAsync(bob, "customers_query", new JsonObject { ["select"] = "CompanyName,Phone" }))
            .ShouldAllBe(i => Has(i, "Phone"));

        foreach (var client in new[] { alice, dave, carol })
        {
            (await ToolNamesAsync(client)).ShouldNotContain(t => CustomerTools.Contains(t));
        }

        var forAlice = await CallAsync(alice, "customers_query", new JsonObject());
        Text(forAlice).ShouldBe(McpResultMapper.UnavailableMessage);
        Factory.Northwind.Requests.ShouldNotContain(r => r.EntitySet == "Employees" && r.Options.ContainsKey("$filter"));
    }

    [Fact]
    public async Task Scenario4_UserWithoutRights_SeesNoTools_AndGetsNeutralErrors()
    {
        await using var eve = await ClientAsync("eve", "unknown_role");

        (await ToolNamesAsync(eve)).ShouldBeEmpty();
        var unknown = await CallAsync(eve, "no_such_tool", new JsonObject());
        foreach (var tool in new[] { "articles_query", "employee_get", "customers_query" })
        {
            var result = await CallAsync(eve, tool, new JsonObject { ["id"] = 1 });
            result.IsError.ShouldBe(true);
            Text(result).ShouldBe(Text(unknown));
        }

        Factory.Northwind.Requests.ShouldBeEmpty();
    }

    [Fact]
    public async Task Scenario6_Viewer_RowConstraintCannotBeEscapedWithOr()
    {
        await using var carol = await ClientAsync("carol", "viewer");

        var items = await AllItemsAsync(carol, "articles_query", new JsonObject { ["filter"] = "Discontinued eq true or ProductID gt 0", ["select"] = "ProductID,Discontinued" });

        items.Count.ShouldBe(7);
        items.ShouldAllBe(i => !i.GetProperty("Discontinued").GetBoolean());
        Factory.Northwind.Requests.ShouldAllBe(r => r.Options["$filter"] == "(Discontinued eq true or ProductID gt 0) and Discontinued eq false");

        // The literal filter of the plan touches UnitPrice and is therefore denied as a whole.
        (await CallAsync(carol, "articles_query", new JsonObject { ["filter"] = "Discontinued eq true or UnitPrice gt 5" })).IsError.ShouldBe(true);
    }

    [Fact]
    public async Task Scenario7_DiscontinuedArticle_IsNotFoundForViewer_ButVisibleForSales()
    {
        await using var carol = await ClientAsync("carol", "viewer");
        await using var bob = await ClientAsync("bob", "sales");

        var forCarol = await CallAsync(carol, "article_get", new JsonObject { ["id"] = 5 });
        var forBob = await CallAsync(bob, "article_get", new JsonObject { ["id"] = 5 });

        forCarol.IsError.ShouldBe(true);
        Text(forCarol).ShouldBe(McpResultMapper.UnavailableMessage);
        forBob.IsError.ShouldNotBe(true);
        JsonElement.Parse(Text(forBob)).GetProperty("ProductName").GetString().ShouldBe("Chef Anton's Gumbo Mix");
    }

    [Fact]
    public async Task Scenario8_HrUk_SeesOnlyUkEmployees_AndCountMatches()
    {
        await using var dave = await ClientAsync("dave", "hr_uk");

        var page = await PageAsync(dave, "employees_query", new JsonObject { ["select"] = "FirstName,Country", ["count"] = true });
        var items = await AllItemsAsync(dave, "employees_query", new JsonObject { ["select"] = "FirstName,Country" });

        items.ShouldAllBe(i => i.GetProperty("Country").GetString() == "UK");
        items.Count.ShouldBe(4);
        page.GetProperty("count").GetInt32().ShouldBe(items.Count);
    }

    [Fact]
    public async Task Paging_ReturnsCursorAndNextPage()
    {
        await using var bob = await ClientAsync("bob", "sales");

        var first = await PageAsync(bob, "articles_query", new JsonObject { ["select"] = "ProductID" });
        var second = await PageAsync(bob, "articles_query", new JsonObject { ["select"] = "ProductID", ["cursor"] = first.GetProperty("cursor").GetString() });

        first.GetProperty("items").GetArrayLength().ShouldBe(5);
        second.GetProperty("items")[0].GetProperty("ProductID").GetInt32().ShouldBe(9);
    }

    [Fact]
    public async Task InvalidQuery_IsReportedToTheModel_WithoutDownstreamCall()
    {
        await using var bob = await ClientAsync("bob", "sales");

        var result = await CallAsync(bob, "articles_query", new JsonObject { ["select"] = "*" });

        result.IsError.ShouldBe(true);
        Text(result).ShouldStartWith("Invalid arguments:");
        Factory.Northwind.Requests.ShouldBeEmpty();
    }

    public async ValueTask DisposeAsync()
    {
        await Factory.DisposeAsync();
        GC.SuppressFinalize(this);
    }

    protected abstract string CreateToken(string user, string[] roles);

    private Task<McpClient> ClientAsync(string user, string role) => Factory.CreateMcpClientAsync(CreateToken(user, [role]));

    private static async Task<List<string>> ToolNamesAsync(McpClient client) =>
        (await client.ListToolsAsync(cancellationToken: TestContext.Current.CancellationToken)).Select(t => t.Name).ToList();

    private static async Task<CallToolResult> CallAsync(McpClient client, string tool, JsonObject arguments)
    {
        var args = arguments.ToDictionary(p => p.Key, p => (object?)JsonSerializer.SerializeToElement(p.Value));
        return await client.CallToolAsync(tool, args, cancellationToken: TestContext.Current.CancellationToken);
    }

    private static async Task<JsonElement> PageAsync(McpClient client, string tool, JsonObject arguments)
    {
        var result = await CallAsync(client, tool, arguments);
        result.IsError.ShouldNotBe(true, Text(result));
        return JsonElement.Parse(Text(result));
    }

    /// <summary>Follows the cursor through all pages (same arguments plus cursor).</summary>
    private static async Task<List<JsonElement>> AllItemsAsync(McpClient client, string tool, JsonObject arguments)
    {
        arguments["top"] = 50;
        var items = new List<JsonElement>();
        for (var pages = 0; pages < 20; pages++)
        {
            var page = await PageAsync(client, tool, arguments);
            items.AddRange(page.GetProperty("items").EnumerateArray());
            if (!page.TryGetProperty("cursor", out var cursor))
            {
                return items;
            }

            arguments["cursor"] = cursor.GetString();
        }

        throw new InvalidOperationException("Too many pages.");
    }

    private static bool Has(JsonElement item, string property) => item.TryGetProperty(property, out _);

    private static string Text(CallToolResult result) => string.Concat(result.Content.OfType<TextContentBlock>().Select(b => b.Text));
}
