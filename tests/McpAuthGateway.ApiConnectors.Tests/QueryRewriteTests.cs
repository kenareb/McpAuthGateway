using System.Collections.Generic;
using McpAuthGateway.ApiConnectors.Northwind;
using McpAuthGateway.ApiConnectors.OData;
using McpAuthGateway.Core.Authorization;
using Microsoft.OData.UriParser;
using Shouldly;
using Xunit;
using static McpAuthGateway.ApiConnectors.Tests.ODataTestData;

namespace McpAuthGateway.ApiConnectors.Tests;

public sealed class QueryRewriteTests
{
    private static readonly RowConstraint NotDiscontinued = Constraint("Products", "Discontinued", ComparisonOperator.Eq, false);
    private static readonly RowConstraint OnlyUk = Constraint("Employees", "Country", ComparisonOperator.Eq, "UK");

    [Fact]
    public void WithoutConstraints_RebuildsOnlyValidatedParts()
    {
        var uri = Parse("QueryProducts", """{"filter":"UnitPrice gt 50","select":"ProductName,UnitPrice"}""").BuildRelativeUri([]);

        PathOf(uri).ShouldBe("Products");
        Options(uri).ShouldBe(new Dictionary<string, string>
        {
            ["$filter"] = "UnitPrice gt 50",
            ["$select"] = "ProductName,UnitPrice",
            ["$top"] = "20",
        }, ignoreOrder: true);
    }

    [Fact]
    public void Constraint_IsAndedAndUserOrCannotEscape()
    {
        var uri = Parse("QueryProducts", """{"filter":"Discontinued eq true or UnitPrice gt 5"}""").BuildRelativeUri([NotDiscontinued]);

        var filter = Options(uri)["$filter"];
        filter.ShouldBe("(Discontinued eq true or UnitPrice gt 5) and Discontinued eq false");
        var root = ParseFilter("Products", filter).ShouldBeOfType<BinaryOperatorNode>();
        root.OperatorKind.ShouldBe(BinaryOperatorKind.And);
        root.Left.ShouldBeOfType<BinaryOperatorNode>().OperatorKind.ShouldBe(BinaryOperatorKind.Or);
    }

    [Fact]
    public void Constraint_WithoutUserFilter_BecomesTheFilter()
    {
        var uri = Parse("QueryEmployees", """{"count":true}""").BuildRelativeUri([OnlyUk]);

        Options(uri)["$filter"].ShouldBe("Country eq 'UK'");
        Options(uri)["$count"].ShouldBe("true");
    }

    [Fact]
    public void KeyAccess_BecomesCollectionQueryWithConstraint()
    {
        var uri = Parse("GetProduct", """{"id":5}""").BuildRelativeUri([NotDiscontinued]);

        PathOf(uri).ShouldBe("Products");
        Options(uri)["$filter"].ShouldBe("ProductID eq 5 and Discontinued eq false");
        Options(uri).ShouldNotContainKey("$top");
    }

    [Fact]
    public void StringKey_IsSerializedAsLiteral()
    {
        var uri = Parse("GetCustomer", """{"id":"ALFKI"}""").BuildRelativeUri([]);

        Options(uri)["$filter"].ShouldBe("CustomerID eq 'ALFKI'");
    }

    [Fact]
    public void ConstraintOnExpandedEntity_IsNestedFilter()
    {
        var constraint = Constraint("Order_Details", "Quantity", ComparisonOperator.Ne, 0);

        var uri = Parse("QueryProducts", """{"expand":"Order_Details($select=Quantity)"}""").BuildRelativeUri([constraint, NotDiscontinued]);

        Options(uri)["$expand"].ShouldBe("Order_Details($filter=Quantity ne 0;$select=Quantity)");
        Options(uri)["$filter"].ShouldBe("Discontinued eq false");
    }

    [Fact]
    public void ConstraintFields_AreRequestedDownstreamButNotInTheFootprint()
    {
        var detailRule = Constraint("Order_Details", "Discount", ComparisonOperator.Eq, 0);
        var query = Parse("QueryProducts", """{"select":"ProductName","expand":"Order_Details($select=Quantity)"}""");

        var options = Options(query.BuildRelativeUri([NotDiscontinued, detailRule]));

        options["$select"].ShouldBe("ProductName,Discontinued");
        options["$expand"].ShouldBe("Order_Details($filter=Discount eq 0;$select=Quantity,Discount)");
        query.Footprint.Attributes.ShouldNotContain(a => a.Property == "Discontinued" || a.Property == "Discount");
        query.ToNormalizedArguments().GetProperty("select").GetString().ShouldBe("ProductName");
    }

    [Fact]
    public void ConstraintOfUninvolvedEntitySet_IsIgnored()
    {
        var uri = Parse("QueryProducts", "{}").BuildRelativeUri([OnlyUk]);

        Options(uri).ShouldNotContainKey("$filter");
    }

    [Fact]
    public void CompositePredicates_AreTranslated()
    {
        var predicate = new AndPredicate(
        [
            new OrPredicate([new ComparisonPredicate("Country", ComparisonOperator.In, ["UK", "USA"]), new ComparisonPredicate("City", ComparisonOperator.Eq, ["Seattle"])]),
            new NotPredicate(new ComparisonPredicate("Title", ComparisonOperator.Eq, ["Vice President, Sales"])),
        ]);

        var uri = Parse("QueryEmployees", "{}").BuildRelativeUri([new RowConstraint("Employees", predicate)]);

        Options(uri)["$filter"].ShouldBe("(Country eq 'UK' or Country eq 'USA' or City eq 'Seattle') and not(Title eq 'Vice President, Sales')");
    }

    [Fact]
    public void EmptyIn_MatchesNothing()
    {
        var uri = Parse("QueryEmployees", "{}").BuildRelativeUri([new RowConstraint("Employees", new ComparisonPredicate("Country", ComparisonOperator.In, []))]);

        Options(uri)["$filter"].ShouldBe("false");
    }

    [Fact]
    public void Quotes_AreEscaped()
    {
        var uri = Parse("QueryCustomers", "{}").BuildRelativeUri([Constraint("Customers", "ContactName", ComparisonOperator.Eq, "O'Brien')) or (true")]);

        var filter = Options(uri)["$filter"];
        filter.ShouldBe("ContactName eq 'O''Brien'')) or (true'");
        ParseFilter("Customers", filter).ShouldBeOfType<BinaryOperatorNode>().OperatorKind.ShouldBe(BinaryOperatorKind.Equal);
    }

    [Fact]
    public void JsonValues_AreConvertedToEdmTypes()
    {
        var constraint = new RowConstraint("Order_Details", new ComparisonPredicate("UnitPrice", ComparisonOperator.Eq, [System.Text.Json.JsonElement.Parse("14.4")]));

        var uri = Parse("QueryOrderDetails", "{}").BuildRelativeUri([constraint]);

        Options(uri)["$filter"].ShouldBe("UnitPrice eq 14.4");
    }

    [Theory]
    [InlineData("Products", "Salary", true)]
    [InlineData("Products", "Discontinued", "no")]
    [InlineData("Products", "ProductID", 1.5)]
    [InlineData("Product", "Discontinued", false)]
    public void InvalidConstraints_FailClosed(string entitySet, string property, object value)
    {
        var query = Parse("QueryProducts", "{}");

        Should.Throw<ODataEnforcementException>(() => query.BuildRelativeUri([Constraint(entitySet, property, ComparisonOperator.Eq, value)]));
    }

    [Fact]
    public void EqWithSeveralValues_FailsClosed()
    {
        var query = Parse("QueryProducts", "{}");

        Should.Throw<ODataEnforcementException>(() => query.BuildRelativeUri([Constraint("Products", "ProductID", ComparisonOperator.Eq, 1, 2)]));
    }

    // The public Northwind service builds $skiptoken from the $orderby values only ('Germany'), so every row sharing
    // the last value of a page was lost. The key makes the order total and the skip token unique ('Germany','MORGK').
    [Theory]
    [InlineData("QueryCustomers", "Country", "Country,CustomerID")]
    [InlineData("QueryCustomers", "Country desc,City", "Country desc,City,CustomerID")]
    [InlineData("QueryOrderDetails", "UnitPrice desc", "UnitPrice desc,OrderID,ProductID")]
    [InlineData("QueryOrderDetails", "ProductID", "ProductID,OrderID")]
    [InlineData("QueryCustomers", "CustomerID desc", "CustomerID desc")]
    public void OrderBy_GetsKeyTieBreakerDownstream(string operation, string orderBy, string expected)
    {
        var uri = Parse(operation, $$"""{"orderby":"{{orderBy}}"}""").BuildRelativeUri([]);

        Options(uri)["$orderby"].ShouldBe(expected);
    }

    [Fact]
    public void WithoutOrderBy_NoTieBreakerIsAdded()
    {
        var uri = Parse("QueryCustomers", "{}").BuildRelativeUri([]);

        Options(uri).ShouldNotContainKey("$orderby");
    }

    [Fact]
    public void TieBreaker_IsInTheFootprintButNotInTheNormalizedArguments()
    {
        var query = Parse("QueryCustomers", """{"orderby":"Country"}""");

        query.Footprint.Attributes.ShouldContain(a => a.EntityType == "Customers" && a.Property == "CustomerID" && a.Usage == AttributeUsage.Sorted);
        query.ToNormalizedArguments().GetProperty("orderby").GetString().ShouldBe("Country");
    }

    [Fact]
    public void TieBreaker_IsKeptWithACursor()
    {
        var cursor = ODataCursor.Encode("'Germany','MORGK'");

        var uri = Parse("QueryCustomers", $$"""{"orderby":"Country","cursor":"{{cursor}}"}""").BuildRelativeUri([]);

        Options(uri)["$orderby"].ShouldBe("Country,CustomerID");
        Options(uri)["$skiptoken"].ShouldBe("'Germany','MORGK'");
    }

    private static SingleValueNode ParseFilter(string entitySet, string filter)
    {
        var set = NorthwindModel.Slice.EntitySet(entitySet);
        var parser = new ODataQueryOptionParser(NorthwindModel.Slice.Model, set.EntityType, set, new Dictionary<string, string> { ["$filter"] = filter });
        return parser.ParseFilter().Expression;
    }
}
