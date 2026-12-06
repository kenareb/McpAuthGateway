using System;
using System.Collections.Generic;
using System.Linq;
using System.Net.Http;
using System.Text.Json;
using System.Threading.Tasks;
using McpAuthGateway.ApiConnectors.Northwind;
using McpAuthGateway.ApiConnectors.OData;
using McpAuthGateway.Core.Analysis;
using McpAuthGateway.Core.Authorization;
using McpAuthGateway.Core.Connectors;
using McpAuthGateway.Core.Identity;
using McpAuthGateway.TestKit.OData;
using Microsoft.Extensions.Logging.Abstractions;
using Shouldly;
using Xunit;
using static McpAuthGateway.ApiConnectors.Tests.ODataTestData;

namespace McpAuthGateway.ApiConnectors.Tests;

public sealed class NorthwindConnectorTests : IAsyncDisposable
{
    private static readonly Subject Carol = new("https://idp.test/", "carol", null, "mcp-client", new HashSet<string>(), new HashSet<string> { "viewer" });
    private static readonly RowConstraint NotDiscontinued = Constraint("Products", "Discontinued", ComparisonOperator.Eq, false);
    private static readonly RowConstraint OnlyUk = Constraint("Employees", "Country", ComparisonOperator.Eq, "UK");

    private readonly FakeODataServer _server = new();
    private readonly ODataConnector _connector;

    public NorthwindConnectorTests()
    {
        _connector = NorthwindConnector.Create(_server.CreateClient, ODataConnectorAuth.Anonymous, NullLogger.Instance);
    }

    [Fact]
    public async Task Query_SendsConstraintToService_AndReturnsOnlyPermittedRows()
    {
        var result = await InvokeAsync("QueryProducts", """{"filter":"Discontinued eq true or ProductID gt 0","top":50,"count":true}""", NotDiscontinued);

        var request = _server.Requests.Single();
        request.Options["$filter"].ShouldBe("(Discontinued eq true or ProductID gt 0) and Discontinued eq false");
        request.Authorization.ShouldBeNull();
        result.Content.GetProperty("count").GetInt32().ShouldBe(7);
        Items(result).ShouldAllBe(i => i.GetProperty("Discontinued").GetBoolean() == false);
    }

    [Fact]
    public async Task Paging_CursorFetchesNextPage_WithConstraintReapplied()
    {
        var first = await InvokeAsync("QueryEmployees", """{"select":"EmployeeID,Country","top":50}""", OnlyUk);
        first.Content.TryGetProperty("cursor", out _).ShouldBeFalse();

        _server.PageSize = 2;
        var page1 = await InvokeAsync("QueryEmployees", """{"select":"EmployeeID,Country","top":50}""", OnlyUk);
        var cursor = page1.Content.GetProperty("cursor").GetString()!;
        var page2 = await InvokeAsync("QueryEmployees", JsonSerializer.Serialize(new { select = "EmployeeID,Country", top = 50, cursor }), OnlyUk);

        Items(page1).Select(i => i.GetProperty("EmployeeID").GetInt32()).ShouldBe([5, 6]);
        Items(page2).Select(i => i.GetProperty("EmployeeID").GetInt32()).ShouldBe([7, 9]);
        _server.Requests.Last().Options["$filter"].ShouldBe("Country eq 'UK'");
        _server.Requests.Last().Options["$skiptoken"].ShouldBe("2");
    }

    [Fact]
    public async Task ServerIgnoringSelect_IsProjectedByResponseGuard()
    {
        _server.IgnoreSelect = true;

        var result = await InvokeAsync("QueryEmployees", """{"select":"FirstName"}""");

        Items(result).ShouldAllBe(i => i.EnumerateObject().Select(p => p.Name).SequenceEqual(new[] { "FirstName" }));
        result.Content.GetRawText().ShouldNotContain("Salary");
        result.Content.GetRawText().ShouldNotContain("@odata");
    }

    [Fact]
    public async Task ServerIgnoringConstraint_FailsClosed()
    {
        _server.IgnoreFilter = true;

        await Should.ThrowAsync<ODataEnforcementException>(() => InvokeAsync("QueryProducts", """{"select":"ProductName,Discontinued"}""", NotDiscontinued).AsTask());
    }

    // Without the constraint field in select, the response guard used to wave every row through.
    [Fact]
    public async Task ServerIgnoringConstraint_FailsClosed_EvenIfTheConstraintFieldIsNotSelected()
    {
        _server.IgnoreFilter = true;

        await Should.ThrowAsync<ODataEnforcementException>(() => InvokeAsync("QueryEmployees", """{"select":"FirstName"}""", OnlyUk).AsTask());
    }

    [Fact]
    public async Task ConstraintField_IsFetchedForTheCheckButNotReturned()
    {
        var result = await InvokeAsync("QueryEmployees", """{"select":"FirstName"}""", OnlyUk);

        _server.Requests.Single().Options["$select"].ShouldBe("FirstName,Country");
        Items(result).Count.ShouldBe(4);
        Items(result).ShouldAllBe(i => i.EnumerateObject().Select(p => p.Name).SequenceEqual(new[] { "FirstName" }));
    }

    [Fact]
    public async Task ForeignNextLink_FailsClosed()
    {
        _server.PageSize = 1;
        _server.NextLinkBaseOverride = "https://evil.test/odata/";

        await Should.ThrowAsync<ODataEnforcementException>(() => InvokeAsync("QueryCustomers", "{}").AsTask());
    }

    [Theory]
    [InlineData(1, false)]
    [InlineData(5, true)]
    public async Task KeyAccess_FilteredByConstraint_IsNotFound(int id, bool notFound)
    {
        var result = await InvokeAsync("GetProduct", $$"""{"id":{{id}}}""", NotDiscontinued);

        result.IsNotFound.ShouldBe(notFound);
        _server.Requests.Single().Options["$filter"].ShouldBe($"ProductID eq {id} and Discontinued eq false");
    }

    [Fact]
    public async Task StringKey_ReturnsSingleItem()
    {
        var result = await InvokeAsync("GetCustomer", """{"id":"BONAP","select":"CompanyName,Phone"}""");

        result.Content.GetProperty("CompanyName").GetString().ShouldBe("Bon app'");
        result.Content.GetProperty("Phone").GetString().ShouldBe("91.24.45.40");
    }

    [Fact]
    public async Task Expand_ReturnsProjectedRelatedRows()
    {
        var result = await InvokeAsync("QueryProducts", """{"filter":"ProductID eq 1","select":"ProductName,UnitPrice","expand":"Order_Details($select=Quantity)"}""");

        var item = Items(result).Single();
        item.GetProperty("UnitPrice").GetDecimal().ShouldBe(18.00m);
        item.GetProperty("Order_Details").EnumerateArray().Select(d => d.GetProperty("Quantity").GetInt32()).ShouldBe([9, 35]);
        item.GetProperty("Order_Details")[0].EnumerateObject().Count().ShouldBe(1);
    }

    [Fact]
    public async Task DownstreamError_IsNotPassedThrough()
    {
        _server.Authorize = _ => false;

        var ex = await Should.ThrowAsync<HttpRequestException>(() => InvokeAsync("QueryProducts", "{}").AsTask());

        ex.Message.ShouldBe("Downstream service answered 401.");
    }

    [Fact]
    public async Task OversizedResponse_FailsClosed()
    {
        using var csdl = typeof(NorthwindModel).Assembly.GetManifestResourceStream("McpAuthGateway.ApiConnectors.Northwind.Northwind.csdl.xml")!;
        var tiny = ODataSlice.FromCsdl(csdl, NorthwindModel.Slice.Policies, new ODataLimits { MaxResponseBytes = 200 });
        var connector = new ODataConnector("northwind", tiny, NorthwindModel.Operations, _server.CreateClient, ODataConnectorAuth.Anonymous, NullLogger.Instance);
        var arguments = ODataQuery.Parse(tiny, Binding("QueryProducts"), JsonElement.Parse("{}")).ToNormalizedArguments();

        await Should.ThrowAsync<ODataEnforcementException>(() =>
            connector.InvokeAsync(new ConnectorCall("QueryProducts", arguments, Carol, []), TestContext.Current.CancellationToken).AsTask());
    }

    [Fact]
    public async Task UnknownOperation_Throws()
    {
        await Should.ThrowAsync<InvalidOperationException>(() =>
            _connector.InvokeAsync(new ConnectorCall("DeleteProducts", JsonElement.Parse("{}"), Carol, []), TestContext.Current.CancellationToken).AsTask());
    }

    [Fact]
    public void CredentialModeWithoutProvider_IsRejected()
    {
        Should.Throw<ArgumentException>(() => NorthwindConnector.Create(_server.CreateClient, new ODataConnectorAuth(DownstreamAuthMode.ClientCredentials), NullLogger.Instance));
    }

    // Following the cursor with the same arguments must return exactly the rows of the original $skip/$top window,
    // whichever paging style the service uses. Northwind's style used to return no rows (skip applied twice) and
    // more rows than $top (the limit applied per page).
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Paging_WithSkipAndTop_ReturnsExactlyTheRequestedWindow(bool remainderPaging)
    {
        _server.RemainderPaging = remainderPaging;
        _server.PageSize = 2;
        var expected = _server.Data.Products.Select(p => (int)p["ProductID"]!).Order().Skip(3).Take(7).ToList();

        var ids = new List<int>();
        string? cursor = null;
        for (var pages = 0; pages < 10; pages++)
        {
            var arguments = JsonSerializer.Serialize(new { select = "ProductID", orderby = "ProductID", skip = 3, top = 7, cursor });
            var page = await InvokeAsync("QueryProducts", arguments);
            ids.AddRange(Items(page).Select(i => i.GetProperty("ProductID").GetInt32()));
            if (!page.Content.TryGetProperty("cursor", out var next))
            {
                break;
            }

            cursor = next.GetString();
        }

        ids.ShouldBe(expected);
    }

    public async ValueTask DisposeAsync() => await _server.DisposeAsync();

    private async ValueTask<ConnectorResult> InvokeAsync(string operation, string arguments, params RowConstraint[] constraints)
    {
        var tool = new NorthwindTools().GetTools().Single(t => t.Operation == operation);
        var analysis = await tool.Analyzer.AnalyzeAsync(tool, JsonElement.Parse(arguments), TestContext.Current.CancellationToken);
        var normalized = analysis is AnalysisOk ok ? ok.NormalizedArguments : throw new ShouldAssertException("Analysis failed.");
        return await _connector.InvokeAsync(new ConnectorCall(operation, normalized, Carol, constraints), TestContext.Current.CancellationToken);
    }

    private static List<JsonElement> Items(ConnectorResult result) => result.Content.GetProperty("items").EnumerateArray().ToList();
}
