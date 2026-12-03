using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Threading.Tasks;
using McpAuthGateway.Host.Mcp;
using McpAuthGateway.TestKit;
using ModelContextProtocol.Client;
using ModelContextProtocol.Protocol;
using Shouldly;
using Xunit;

namespace McpAuthGateway.Host.IntegrationTests;

/// <summary>Demo scenarios 1â€“3 and 6â€“8 (plan section 13) end to end: MCP client â†’ gateway â†’ fake Northwind service.</summary>
public sealed class NorthwindScenarioTests : IAsyncDisposable
{
    private static readonly string[] EmployeeTools = ["employees_query", "employee_get"];
    private static readonly string[] CustomerTools = ["customers_query", "customer_get"];

    private readonly GatewayFactory _factory = new();

    public NorthwindScenarioTests()
    {
        _factory.Settings["Gateway:ExposeDeniedAttributes"] = "true";
        _factory.Pdp.Decide = DemoPolicy.Decide;
    }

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
        _factory.Northwind.Requests.ShouldNotContain(r => r.EntitySet == "Employees" && r.Options.ContainsKey("$filter"));
    }

    [Fact]
    public async Task Scenario6_Viewer_RowConstraintCannotBeEscapedWithOr()
    {
        await using var carol = await ClientAsync("carol", "viewer");

        var items = await AllItemsAsync(carol, "articles_query", new JsonObject { ["filter"] = "Discontinued eq true or ProductID gt 0", ["select"] = "ProductID,Discontinued" });

        items.Count.ShouldBe(7);
        items.ShouldAllBe(i => !i.GetProperty("Discontinued").GetBoolean());
        _factory.Northwind.Requests.ShouldAllBe(r => r.Options["$filter"] == "(Discontinued eq true or ProductID gt 0) and Discontinued eq false");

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
        _factory.Northwind.Requests.ShouldBeEmpty();
    }

    public async ValueTask DisposeAsync() => await _factory.DisposeAsync();

    private Task<McpClient> ClientAsync(string user, string role) => _factory.CreateMcpClientAsync(GatewayFactory.Token(_factory.IssuerA, user, role));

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
