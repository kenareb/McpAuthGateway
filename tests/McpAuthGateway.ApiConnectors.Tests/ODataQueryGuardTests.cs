using System.Linq;
using System.Text.Json;
using System.Threading.Tasks;
using McpAuthGateway.ApiConnectors.Northwind;
using McpAuthGateway.ApiConnectors.OData;
using McpAuthGateway.Core.Analysis;
using McpAuthGateway.Core.Authorization;
using Shouldly;
using Xunit;
using static McpAuthGateway.ApiConnectors.Tests.ODataTestData;

namespace McpAuthGateway.ApiConnectors.Tests;

public sealed class ODataQueryGuardTests
{
    [Fact]
    public void NoSelect_UsesDefaultSelect_NotAllProperties()
    {
        var query = Parse("QueryProducts", "{}");

        query.SelectedProperties.ShouldBe(["ProductID", "ProductName", "QuantityPerUnit", "Discontinued"]);
        query.Footprint.Attributes.ShouldAllBe(a => a.RequiredAction == "article:read");
        query.Top.ShouldBe(20);
    }

    [Fact]
    public void SelectedPrice_RequiresPriceRead()
    {
        var query = Parse("QueryProducts", """{"select":"ProductName,UnitPrice"}""");

        Attributes(query).ShouldBe("Products.ProductID:Paged:article:read Products.ProductName:Selected:article:read Products.UnitPrice:Selected:price:read");
    }

    // Lists read the key for sorting and paging (skip tokens carry key values), with or without orderby.
    [Theory]
    [InlineData("QueryCustomers", """{"select":"City"}""", "Customers.CustomerID:Paged:customer:read")]
    [InlineData("QueryCustomers", """{"select":"City","orderby":"City"}""", "Customers.CustomerID:Paged:customer:read")]
    [InlineData("QueryOrderDetails", """{"select":"Quantity"}""", "Order_Details.OrderID:Paged:price:list Order_Details.ProductID:Paged:price:list")]
    public void ListQueries_ReadTheKeyForPaging(string operation, string arguments, string paged)
    {
        var attributes = Parse(operation, arguments).Footprint.Attributes.Where(a => a.Usage == AttributeUsage.Paged);

        string.Join(" ", attributes.Select(a => $"{a.EntityType}.{a.Property}:{a.Usage}:{a.RequiredAction}").Order(System.StringComparer.Ordinal)).ShouldBe(paged);
    }

    [Fact]
    public void KeyAccess_HasNoPagingKey()
    {
        Parse("GetCustomer", """{"id":"ALFKI","select":"City"}""").Footprint.Attributes.ShouldNotContain(a => a.Usage == AttributeUsage.Paged);
    }

    [Fact]
    public void FilterAndOrderBy_CountAsAccess_FilterOracle()
    {
        var query = Parse("QueryProducts", """{"select":"ProductName","filter":"UnitPrice gt 50","orderby":"UnitsInStock desc"}""");

        query.Footprint.Attributes.ShouldContain(new AttributeRef("Products", "UnitPrice", AttributeUsage.Filtered, "price:read"));
        query.Footprint.Attributes.ShouldContain(new AttributeRef("Products", "UnitsInStock", AttributeUsage.Sorted, "article:read_stock"));
    }

    [Fact]
    public void Expand_RequiresNavigationAndTargetFieldRights()
    {
        var query = Parse("QueryProducts", """{"select":"ProductName","expand":"Order_Details"}""");

        query.Footprint.Attributes.ShouldContain(new AttributeRef("Products", "Order_Details", AttributeUsage.Expanded, "price:list"));
        query.Footprint.Attributes.Where(a => a.EntityType == "Order_Details").Select(a => a.RequiredAction).Distinct()
            .ShouldBe(["price:list", "price:read"], ignoreOrder: true);
        query.Expansions.Single().Properties.ShouldBe(["OrderID", "ProductID", "UnitPrice", "Quantity", "Discount"]);
    }

    [Fact]
    public void ExpandWithNestedSelect_LimitsTargetFields()
    {
        var query = Parse("QueryProducts", """{"expand":"Order_Details($select=Quantity)"}""");

        query.Expansions.Single().Properties.ShouldBe(["Quantity"]);
        query.Footprint.Attributes.ShouldContain(new AttributeRef("Order_Details", "Quantity", AttributeUsage.Selected, "price:read"));
    }

    [Fact]
    public void KeyAccess_RecordsResourceIdAndKeyField()
    {
        var query = Parse("GetCustomer", """{"id":"ALFKI","select":"Phone"}""");

        query.Footprint.Resource.ShouldBe(new ResourceRef("Customers", "ALFKI", null));
        query.Footprint.Attributes.ShouldContain(new AttributeRef("Customers", "CustomerID", AttributeUsage.Filtered, "customer:read"));
        query.Footprint.Attributes.ShouldContain(new AttributeRef("Customers", "Phone", AttributeUsage.Selected, "customer:read_contact"));
    }

    [Theory]
    [InlineData("QueryProducts", """{"apply":"groupby((ProductName))"}""", "Unknown argument")]
    [InlineData("QueryProducts", """{"search":"chai"}""", "Unknown argument")]
    [InlineData("QueryProducts", """{"select":"*"}""", "select=*")]
    [InlineData("QueryProducts", """{"select":"Order_Details"}""", "plain fields")]
    [InlineData("QueryProducts", """{"select":"SupplierID"}""", "Invalid OData query")]
    [InlineData("QueryProducts", """{"filter":"unitprice gt 5"}""", "Invalid OData query")]
    [InlineData("QueryProducts", """{"filter":"UnitPrice gt 5&$select=UnitPrice"}""", "Invalid OData query")]
    [InlineData("QueryProducts", """{"filter":"1 eq 1) or (1 eq 1"}""", "Invalid OData query")]
    [InlineData("QueryProducts", """{"filter":"Order_Details/any(d: d/Quantity gt 5)"}""", "Unsupported filter")]
    [InlineData("QueryProducts", """{"filter":"substring(ProductName,1) eq 'hai'"}""", "Unsupported filter")]
    [InlineData("QueryProducts", """{"filter":"UnitPrice add 1 gt 50"}""", "operator Add")]
    [InlineData("QueryProducts", """{"filter":"UnitPrice sub 1 gt 50"}""", "operator Subtract")]
    [InlineData("QueryProducts", """{"filter":"UnitPrice mul 2 gt 100"}""", "operator Multiply")]
    [InlineData("QueryProducts", """{"filter":"UnitPrice div 2 gt 25"}""", "operator Divide")]
    [InlineData("QueryProducts", """{"filter":"UnitPrice divby 2 gt 25"}""", "Invalid OData query")]
    [InlineData("QueryProducts", """{"filter":"ProductID mod 2 eq 0"}""", "operator Modulo")]
    [InlineData("QueryProducts", """{"filter":"-UnitPrice lt -50"}""", "operator Negate")]
    [InlineData("QueryProducts", """{"filter":"Discontinued eq false and length(ProductName) add 1 gt 5"}""", "operator Add")]
    [InlineData("QueryProducts", """{"filter":"UnitPrice gt @p"}""", "")]
    [InlineData("QueryOrderDetails", """{"filter":"Product/UnitPrice gt 5"}""", "cannot be used in filter")]
    [InlineData("QueryProducts", """{"orderby":"Order_Details/$count desc"}""", "")]
    [InlineData("QueryProducts", """{"orderby":"ProductID,ProductName,UnitPrice,Discontinued"}""", "orderby")]
    [InlineData("QueryProducts", """{"expand":"Order_Details($filter=Quantity gt 1)"}""", "only select")]
    [InlineData("QueryProducts", """{"expand":"Order_Details($expand=Product)"}""", "")]
    [InlineData("QueryProducts", """{"expand":"Category"}""", "Invalid OData query")]
    [InlineData("QueryOrderDetails", """{"expand":"Product"}""", "Unknown argument")]
    [InlineData("QueryEmployees", """{"expand":"Orders"}""", "Unknown argument")]
    [InlineData("QueryProducts", """{"top":0}""", "between 1 and 50")]
    [InlineData("QueryProducts", """{"top":51}""", "between 1 and 50")]
    [InlineData("QueryProducts", """{"top":"10"}""", "between 1 and 50")]
    [InlineData("QueryProducts", """{"skip":-1}""", "between 0")]
    [InlineData("QueryProducts", """{"count":"yes"}""", "boolean")]
    [InlineData("QueryProducts", """{"filter":42}""", "must be a string")]
    [InlineData("QueryProducts", """{"cursor":"not-a-cursor"}""", "Invalid cursor")]
    [InlineData("QueryProducts", """[1,2]""", "JSON object")]
    [InlineData("GetCustomer", """{"id":"alfki"}""", "invalid format")]
    [InlineData("GetCustomer", """{"id":"ALFKI') or ('A"}""", "invalid format")]
    [InlineData("GetCustomer", """{}""", "required")]
    [InlineData("GetProduct", """{"id":"5"}""", "integer")]
    [InlineData("GetProduct", """{"id":5,"filter":"Discontinued eq true"}""", "Unknown argument")]
    public void InvalidArguments_AreRejected(string operation, string arguments, string messagePart)
    {
        var ex = Should.Throw<ODataQueryException>(() => Parse(operation, arguments));

        ex.Message.ShouldContain(messagePart);
    }

    // The operator allowlist of ADR-010: comparisons, and/or/not, in.
    [Theory]
    [InlineData("ProductID eq 1")]
    [InlineData("ProductID ne 1")]
    [InlineData("UnitPrice gt 5")]
    [InlineData("UnitPrice ge 5")]
    [InlineData("UnitPrice lt 5")]
    [InlineData("UnitPrice le 5")]
    [InlineData("UnitPrice gt -5")]
    [InlineData("ProductID in (1,2) and not (Discontinued eq true or UnitPrice lt 1.5)")]
    public void AllowedOperators_AreAccepted(string filter)
    {
        Should.NotThrow(() => Parse("QueryProducts", JsonSerializer.Serialize(new { filter })));
    }

    [Fact]
    public void TooManyFilterNodes_AreRejected()
    {
        var filter = string.Join(" or ", Enumerable.Range(1, 30).Select(i => $"ProductID eq {i}"));

        Should.Throw<ODataQueryException>(() => Parse("QueryProducts", JsonSerializer.Serialize(new { filter })))
            .Message.ShouldContain("too complex");
    }

    [Fact]
    public void OverlongArgument_IsRejected()
    {
        var filter = "ProductName eq '" + new string('x', 2_100) + "'";

        Should.Throw<ODataQueryException>(() => Parse("QueryProducts", JsonSerializer.Serialize(new { filter })))
            .Message.ShouldContain("too long");
    }

    [Theory]
    [InlineData("QueryProducts", """{}""")]
    [InlineData("QueryProducts", """{"filter":"UnitPrice gt 50 and (Discontinued eq false or startswith(ProductName,'Ch'))","select":"ProductName,UnitPrice","orderby":"UnitPrice desc,ProductName","top":5,"skip":10,"count":true}""")]
    [InlineData("QueryProducts", """{"filter":"ProductID in (1,2,3) and not contains(tolower(ProductName),'x')","expand":"Order_Details($select=Quantity,Discount)"}""")]
    [InlineData("QueryEmployees", """{"filter":"Country eq 'UK' and year(BirthDate) lt 1960","select":"FirstName,BirthDate"}""")]
    [InlineData("QueryCustomers", """{"filter":"ContactName eq 'O''Brien'","select":"CustomerID,ContactName"}""")]
    [InlineData("QueryOrderDetails", """{"filter":"Discount gt 0.1 and Quantity ge 10","orderby":"UnitPrice"}""")]
    [InlineData("GetCustomer", """{"id":"ALFKI","select":"CompanyName,Phone"}""")]
    [InlineData("GetProduct", """{"id":11,"expand":"Order_Details"}""")]
    public void Normalization_IsStable_ParseBuildParse(string operation, string arguments)
    {
        var first = Parse(operation, arguments);
        var normalized = first.ToNormalizedArguments();
        var second = ODataQuery.Parse(NorthwindModel.Slice, Binding(operation), normalized);

        second.ToNormalizedArguments().GetRawText().ShouldBe(normalized.GetRawText());
        Attributes(second).ShouldBe(Attributes(first));
        second.BuildRelativeUri([]).ShouldBe(first.BuildRelativeUri([]));
    }

    [Fact]
    public void Cursor_RoundTripsThroughNormalization()
    {
        var cursor = ODataCursor.Encode("'ERNSH'");
        var query = Parse("QueryCustomers", JsonSerializer.Serialize(new { cursor }));

        query.SkipToken.ShouldBe("'ERNSH'");
        Options(query.BuildRelativeUri([]))["$skiptoken"].ShouldBe("'ERNSH'");
        query.ToNormalizedArguments().GetProperty("cursor").GetString().ShouldBe(cursor);
    }

    // The cursor is caller input (not signed): its $skip/$top must not get past the limits of the skip/top arguments.
    [Theory]
    [InlineData(null, 10_001L)]
    [InlineData(null, 999_999_999L)]
    [InlineData(51L, null)]
    public void Cursor_BeyondTheLimits_IsRejected(long? top, long? skip)
    {
        var cursor = ODataCursor.Encode("'ERNSH'", top, skip);

        var ex = Should.Throw<ODataQueryException>(() => Parse("QueryCustomers", JsonSerializer.Serialize(new { cursor })));

        ex.Message.ShouldStartWith("Invalid cursor");
    }

    [Fact]
    public void Cursor_AtTheLimits_IsAccepted()
    {
        var cursor = ODataCursor.Encode("'ERNSH'", top: 50, skip: 10_000);

        var options = Options(Parse("QueryCustomers", JsonSerializer.Serialize(new { cursor })).BuildRelativeUri([]));

        options["$skip"].ShouldBe("10000");
        options["$top"].ShouldBe("20");
    }

    [Fact]
    public async Task Guard_ReturnsInvalidWithMessage_AndOkWithNormalizedArguments()
    {
        var tool = new NorthwindTools().GetTools().Single(t => t.Name == "articles_query");

        var invalid = await tool.Analyzer.AnalyzeAsync(tool, JsonElement.Parse("""{"select":"*"}"""), TestContext.Current.CancellationToken);
        var ok = await tool.Analyzer.AnalyzeAsync(tool, JsonElement.Parse("""{"filter":"UnitPrice   gt   50"}"""), TestContext.Current.CancellationToken);

        (invalid is AnalysisInvalid).ShouldBeTrue();
        var normalized = ok is AnalysisOk okResult ? okResult.NormalizedArguments : throw new ShouldAssertException("Expected AnalysisOk.");
        normalized.GetProperty("filter").GetString().ShouldBe("UnitPrice gt 50");
        normalized.GetProperty("top").GetInt32().ShouldBe(20);
    }

    [Fact]
    public void Catalog_HasSevenToolsWithStrictSchemas()
    {
        var tools = new NorthwindTools().GetTools().ToList();

        tools.Select(t => t.Name).ShouldBe(["employees_query", "employee_get", "customers_query", "customer_get", "articles_query", "article_get", "prices_query"]);
        tools.ShouldAllBe(t => t.InputSchema.GetProperty("additionalProperties").GetBoolean() == false);
        tools.Single(t => t.Name == "customers_query").Permission.ShouldBe(new McpAuthGateway.Core.Tools.PermissionRequirement("customer:list", "Customers"));
        tools.Single(t => t.Name == "articles_query").InputSchema.GetProperty("properties").GetProperty("filter").GetProperty("description").GetString()!.ShouldContain("$filter");
    }
}
