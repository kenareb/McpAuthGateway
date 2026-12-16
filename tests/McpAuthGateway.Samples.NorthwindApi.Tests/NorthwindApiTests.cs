using System;
using System.Linq;
using System.Net;
using System.Text.Json;
using System.Threading.Tasks;
using Shouldly;
using Xunit;

namespace McpAuthGateway.Samples.NorthwindApi.Tests;

public sealed class NorthwindApiTests : IDisposable
{
    private readonly NorthwindApiFactory _api = new();

    public void Dispose() => _api.Dispose();

    [Fact]
    public async Task ExchangedToken_IsAccepted()
    {
        var (status, body) = await _api.GetAsync("odata/Employees?$select=FirstName&$top=2", NorthwindApiFactory.Token());

        status.ShouldBe(HttpStatusCode.OK);
        Values(body, "FirstName").ShouldBe(["Nancy", "Andrew"]);
        body.GetProperty("value")[0].TryGetProperty("LastName", out _).ShouldBeFalse();
    }

    [Fact]
    public async Task MissingOrForeignTokens_AreRejectedBeforeThePdp()
    {
        (await _api.GetAsync("odata/Employees", null)).Status.ShouldBe(HttpStatusCode.Unauthorized);
        (await _api.GetAsync("odata/Employees", NorthwindApiFactory.Token(audience: NorthwindApiFactory.Gateway))).Status.ShouldBe(HttpStatusCode.Unauthorized);
        (await _api.GetAsync("odata/Employees", NorthwindApiFactory.Token(typ: "ID"))).Status.ShouldBe(HttpStatusCode.Unauthorized);
        (await _api.GetAsync("odata/Employees", NorthwindApiFactory.Token(scope: "openid"))).Status.ShouldBe(HttpStatusCode.Forbidden);
        (await _api.GetAsync("odata/Employees", NorthwindApiFactory.Token(azp: "mcp-client"))).Status.ShouldBe(HttpStatusCode.Forbidden);
        _api.Opa.Inputs.ShouldBeEmpty();
    }

    [Fact]
    public async Task PdpRequest_CarriesTheUserAndEveryTouchedField()
    {
        await _api.GetAsync("odata/Employees?$select=FirstName&$filter=contains(City,'on') and not (HomePhone eq '1')&$orderby=HireDate", NorthwindApiFactory.Token());

        var input = _api.Opa.Inputs.ShouldHaveSingleItem();
        input.GetProperty("action").GetString().ShouldBe("employee:list");
        var subject = input.GetProperty("subject");
        subject.GetProperty("id").GetString().ShouldBe("user-1");
        subject.GetProperty("client").GetString().ShouldBe(NorthwindApiFactory.Gateway);
        subject.GetProperty("roles").EnumerateArray().Select(r => r.GetString()).ShouldBe(["hr"]);
        Attributes(input).ShouldBe(
        [
            "Employees.City Filtered employee:read_internal",
            "Employees.FirstName Selected employee:read",
            "Employees.HireDate Sorted employee:read_sensitive",
            "Employees.HomePhone Filtered employee:read_sensitive",
        ]);
        input.GetRawText().ShouldNotContain("'on'");
    }

    /// <summary>Also proves that every field of the model is classified: an unclassified one would throw.</summary>
    [Theory]
    [InlineData("Employees", 14)]
    [InlineData("Customers", 11)]
    [InlineData("Products", 8)]
    [InlineData("Order_Details", 5)]
    public async Task WithoutSelect_EveryFieldCountsAsSelected(string entitySet, int fields)
    {
        (await _api.GetAsync($"odata/{entitySet}", NorthwindApiFactory.Token())).Status.ShouldBe(HttpStatusCode.OK);

        Attributes(_api.Opa.Inputs.ShouldHaveSingleItem()).Length.ShouldBe(fields);
    }

    [Fact]
    public async Task Expand_ReportsTheNavigationAndTheRelatedFields()
    {
        var (status, body) = await _api.GetAsync("odata/Products?$select=ProductName&$filter=ProductID eq 1&$expand=Order_Details($select=Quantity;$filter=Discount gt 0)", NorthwindApiFactory.Token());

        status.ShouldBe(HttpStatusCode.OK);
        Attributes(_api.Opa.Inputs.ShouldHaveSingleItem()).ShouldBe(
        [
            "Order_Details.Discount Filtered price:read",
            "Order_Details.Quantity Selected price:read",
            "Products.Order_Details Expanded price:list",
            "Products.ProductID Filtered article:read",
            "Products.ProductName Selected article:read",
        ]);
        body.GetProperty("value")[0].GetProperty("Order_Details").EnumerateArray().Select(d => d.GetProperty("Quantity").GetInt32()).ShouldBe([35]);
    }

    /// <summary>The second check: the request carries no row filter, as if the gateway had forgotten it.</summary>
    [Fact]
    public async Task RowConstraint_IsAppliedEvenIfTheRequestHasNoFilter()
    {
        _api.Opa.Answer = NorthwindApiFactory.UkOnly;

        var (_, all) = await _api.GetAsync("odata/Employees?$select=LastName&$count=true", NorthwindApiFactory.Token());
        var (_, escaped) = await _api.GetAsync("odata/Employees?$select=LastName&$filter=Country eq 'USA' or true", NorthwindApiFactory.Token());

        all.GetProperty("@odata.count").GetInt32().ShouldBe(4);
        Values(all, "LastName").ShouldBe(["Buchanan", "Suyama", "King", "Dodsworth"]);
        Values(escaped, "LastName").ShouldBe(["Buchanan", "Suyama", "King", "Dodsworth"]);
    }

    [Fact]
    public async Task RowConstraint_AppliesToExpandedRows()
    {
        _api.Opa.Answer = """{"result":{"decision":"permit","constraints":[{"entity":"Order_Details","predicate":{"property":"Quantity","eq":9}}]}}""";

        var (_, body) = await _api.GetAsync("odata/Products?$select=ProductName&$filter=ProductID eq 1&$expand=Order_Details($select=OrderID)", NorthwindApiFactory.Token());

        body.GetProperty("value")[0].GetProperty("Order_Details").EnumerateArray().Select(d => d.GetProperty("OrderID").GetInt32()).ShouldBe([10249]);
    }

    [Fact]
    public async Task Deny_Gives403WithoutData()
    {
        _api.Opa.Answer = """{"result":{"decision":"deny","reason":"action_denied"}}""";

        var (status, body) = await _api.GetAsync("odata/Employees", NorthwindApiFactory.Token());

        status.ShouldBe(HttpStatusCode.Forbidden);
        body.GetRawText().ShouldContain("action_denied");
        body.GetRawText().ShouldNotContain("Davolio");
    }

    [Theory]
    [InlineData("{}")]
    [InlineData("not json")]
    [InlineData("""{"result":{"decision":"maybe"}}""")]
    [InlineData("""{"result":{"decision":"permit"}}""")]
    [InlineData("""{"result":{"decision":"permit","constraints":[{"entity":"Employees"}]}}""")]
    [InlineData("""{"result":{"decision":"permit","constraints":[{"entity":"Unknown","predicate":{"property":"Country","eq":"UK"}}]}}""")]
    [InlineData("""{"result":{"decision":"permit","constraints":[{"entity":"Employees","predicate":{"property":"Unknown","eq":"UK"}}]}}""")]
    [InlineData("""{"result":{"decision":"permit","constraints":[{"entity":"Employees","predicate":{"property":"Country","eq":5}}]}}""")]
    [InlineData("""{"result":{"decision":"permit","constraints":[{"entity":"Employees","predicate":{"property":"Country","like":"U"}}]}}""")]
    [InlineData("""{"result":{"decision":"permit","constraints":[{"entity":"Employees","predicate":{"or":[]}}]}}""")]
    [InlineData("""{"result":{"decision":"permit","constraints":[{"entity":"Employees","predicate":{}}]}}""")]
    public async Task UnusableDecisions_FailClosed(string answer)
    {
        _api.Opa.Answer = answer;

        var (status, body) = await _api.GetAsync("odata/Employees", NorthwindApiFactory.Token());

        status.ShouldBe(HttpStatusCode.ServiceUnavailable);
        body.GetRawText().ShouldNotContain("Davolio");
    }

    [Fact]
    public async Task PdpOutage_FailsClosed()
    {
        _api.Opa.Status = HttpStatusCode.InternalServerError;
        (await _api.GetAsync("odata/Employees", NorthwindApiFactory.Token())).Status.ShouldBe(HttpStatusCode.ServiceUnavailable);

        _api.Opa.Unreachable = true;
        (await _api.GetAsync("odata/Employees", NorthwindApiFactory.Token())).Status.ShouldBe(HttpStatusCode.ServiceUnavailable);
    }

    [Theory]
    [InlineData("""{"property":"Country","ne":"UK"}""", 5)]
    [InlineData("""{"property":"EmployeeID","in":[1,5]}""", 2)]
    [InlineData("""{"not":{"property":"Country","eq":"UK"}}""", 5)]
    [InlineData("""{"and":[{"property":"Country","eq":"UK"},{"property":"ReportsTo","eq":5}]}""", 3)]
    [InlineData("""{"or":[{"property":"EmployeeID","eq":1},{"property":"Country","eq":"UK"}]}""", 5)]
    public async Task EveryPredicateShape_IsApplied(string predicate, int rows)
    {
        _api.Opa.Answer = NorthwindApiFactory.UkOnly.Replace("""{"property":"Country","eq":"UK"}""", predicate, StringComparison.Ordinal);

        var (_, body) = await _api.GetAsync("odata/Employees?$count=true", NorthwindApiFactory.Token());

        body.GetProperty("@odata.count").GetInt32().ShouldBe(rows);
    }

    [Theory]
    [InlineData("odata/Products?$filter=Order_Details/any(d: d/UnitPrice gt 100)")]
    [InlineData("odata/Employees?$apply=groupby((HomePhone))")]
    [InlineData("odata/Employees?$compute=HomePhone as X&$select=X")]
    [InlineData("odata/Employees?$filter=Unknown eq 1")]
    [InlineData("odata/Employees?$skiptoken=EmployeeID-5")]
    public async Task UnsupportedQueries_AreRejected(string query)
    {
        (await _api.GetAsync(query, NorthwindApiFactory.Token())).Status.ShouldBe(HttpStatusCode.BadRequest);
    }

    [Fact]
    public async Task NextLinks_ReturnEveryRowOnce()
    {
        var (_, page) = await _api.GetAsync("odata/Employees?$select=EmployeeID&$orderby=Country desc&$skip=1&$top=7", NorthwindApiFactory.Token());
        var ids = page.GetProperty("value").EnumerateArray().Select(e => e.GetProperty("EmployeeID").GetInt32()).ToList();
        ids.Count.ShouldBe(NorthwindController.PageSize);

        var (_, last) = await _api.GetAsync(page.GetProperty("@odata.nextLink").GetString()!, NorthwindApiFactory.Token());
        ids.AddRange(last.GetProperty("value").EnumerateArray().Select(e => e.GetProperty("EmployeeID").GetInt32()));

        ids.ShouldBe([2, 3, 4, 8, 5, 6, 7]);
        last.TryGetProperty("@odata.nextLink", out _).ShouldBeFalse();
    }

    private static string[] Values(JsonElement body, string property) =>
        body.GetProperty("value").EnumerateArray().Select(e => e.GetProperty(property).GetString()!).ToArray();

    private static string[] Attributes(JsonElement input) =>
        input.GetProperty("attributes").EnumerateArray()
            .Select(a => $"{a.GetProperty("entity")}.{a.GetProperty("property")} {a.GetProperty("usage")} {a.GetProperty("action")}")
            .Order(StringComparer.Ordinal).ToArray();
}
