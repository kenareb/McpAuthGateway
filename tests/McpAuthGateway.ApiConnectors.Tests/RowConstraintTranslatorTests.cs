using System;
using System.Text.Json;
using McpAuthGateway.ApiConnectors.OData;
using McpAuthGateway.Core.Authorization;
using Shouldly;
using Xunit;
using static McpAuthGateway.ApiConnectors.Tests.ODataTestData;

namespace McpAuthGateway.ApiConnectors.Tests;

/// <summary>Row constraints of the PDP as typed OData filters; every mismatch fails closed.</summary>
public sealed class RowConstraintTranslatorTests
{
    [Fact]
    public void Composite_predicates_are_translated_with_identities_for_empty_operands()
    {
        var predicate = new OrPredicate([
            new AndPredicate([]),
            new NotPredicate(new ComparisonPredicate("Discontinued", ComparisonOperator.Ne, [true])),
            new OrPredicate([]),
            new ComparisonPredicate("ProductID", ComparisonOperator.In, []),
        ]);

        Filter("QueryProducts", new RowConstraint("Products", predicate))
            .ShouldBe("true or not(Discontinued ne true) or false or false");
    }

    [Fact]
    public void In_becomes_a_chain_of_equalities()
    {
        Filter("QueryProducts", Constraint("Products", "ProductID", ComparisonOperator.In, 1, 2, 3))
            .ShouldBe("ProductID eq 1 or ProductID eq 2 or ProductID eq 3");
    }

    [Fact]
    public void Null_values_become_null_literals()
    {
        var json = JsonElement.Parse("null");

        Filter("QueryProducts", Constraint("Products", "QuantityPerUnit", ComparisonOperator.Ne, json)).ShouldBe("QuantityPerUnit ne null");
    }

    [Theory]
    [InlineData("QueryOrderDetails", "Order_Details", "Quantity", "12", "Quantity eq 12")]
    [InlineData("QueryOrderDetails", "Order_Details", "Discount", "0.25", "Discount eq 0.25")]
    [InlineData("QueryProducts", "Products", "UnitPrice", "18", "UnitPrice eq 18")]
    [InlineData("QueryProducts", "Products", "ProductName", "\"O'Brien\"", "ProductName eq 'O''Brien'")]
    [InlineData("QueryEmployees", "Employees", "HireDate", "\"1994-11-15T00:00:00Z\"", "HireDate eq 1994-11-15T00:00:00Z")]
    public void Json_values_are_converted_to_the_property_type(string operation, string set, string property, string value, string expected)
    {
        Filter(operation, Constraint(set, property, ComparisonOperator.Eq, JsonElement.Parse(value))).ShouldBe(expected);
    }

    [Fact]
    public void Clr_values_are_accepted_for_their_types()
    {
        Filter("QueryEmployees", Constraint("Employees", "HireDate", ComparisonOperator.Eq, new DateTimeOffset(1994, 11, 15, 0, 0, 0, TimeSpan.Zero)))
            .ShouldBe("HireDate eq 1994-11-15T00:00:00Z");
        Filter("QueryOrderDetails", Constraint("Order_Details", "Quantity", ComparisonOperator.Eq, 12L)).ShouldBe("Quantity eq 12");
        Filter("QueryOrderDetails", Constraint("Order_Details", "Quantity", ComparisonOperator.In, (byte)1, (short)2, 3)).ShouldBe("Quantity eq 1 or Quantity eq 2 or Quantity eq 3");
        Filter("QueryOrderDetails", Constraint("Order_Details", "Discount", ComparisonOperator.In, 0.5f, 0.25d, 1)).ShouldStartWith("Discount eq 0.5 or Discount eq 0.25 or Discount eq 1");
        Filter("QueryProducts", Constraint("Products", "Discontinued", ComparisonOperator.Eq, JsonElement.Parse("false"))).ShouldBe("Discontinued eq false");
    }

    [Theory]
    [InlineData("QueryProducts", "Products", "Secret", "1")]
    [InlineData("QueryProducts", "Products", "ProductID", "1.5")]
    [InlineData("QueryProducts", "Products", "ProductID", "\"1\"")]
    [InlineData("QueryProducts", "Products", "ProductID", "99999999999")]
    [InlineData("QueryOrderDetails", "Order_Details", "Quantity", "40000")]
    [InlineData("QueryOrderDetails", "Order_Details", "Quantity", "1.5")]
    [InlineData("QueryOrderDetails", "Order_Details", "Discount", "true")]
    [InlineData("QueryProducts", "Products", "UnitPrice", "\"x\"")]
    [InlineData("QueryProducts", "Products", "Discontinued", "0")]
    [InlineData("QueryProducts", "Products", "ProductName", "true")]
    [InlineData("QueryProducts", "Products", "ProductName", "[1]")]
    [InlineData("QueryProducts", "Products", "UnitPrice", "{}")]
    [InlineData("QueryEmployees", "Employees", "HireDate", "\"yesterday\"")]
    [InlineData("QueryEmployees", "Employees", "HireDate", "5")]
    public void Mismatches_fail_closed(string operation, string set, string property, string value)
    {
        Should.Throw<ODataEnforcementException>(() => Filter(operation, Constraint(set, property, ComparisonOperator.Eq, JsonElement.Parse(value))));
    }

    [Fact]
    public void Eq_and_ne_need_exactly_one_value()
    {
        Should.Throw<ODataEnforcementException>(() => Filter("QueryProducts", Constraint("Products", "ProductID", ComparisonOperator.Eq)));
        Should.Throw<ODataEnforcementException>(() => Filter("QueryProducts", Constraint("Products", "ProductID", ComparisonOperator.Ne, 1, 2)));
    }

    [Fact]
    public void Unknown_operators_fail_closed()
    {
        Should.Throw<ODataEnforcementException>(() => Filter("QueryProducts", Constraint("Products", "ProductID", (ComparisonOperator)99, 1)));
    }

    private static string Filter(string operation, RowConstraint constraint) =>
        Options(Parse(operation, "{}").BuildRelativeUri([constraint]))["$filter"];
}
