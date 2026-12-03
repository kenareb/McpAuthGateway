using System;
using System.Text.Json;
using McpAuthGateway.ApiConnectors.OData;
using McpAuthGateway.Core.Authorization;
using Shouldly;
using Xunit;
using static McpAuthGateway.ApiConnectors.Tests.ODataTestData;

namespace McpAuthGateway.ApiConnectors.Tests;

public sealed class ResponseGuardTests
{
    private static readonly Uri Root = new("https://northwind.test/V4/Northwind.svc/");
    private static readonly RowConstraint NotDiscontinued = Constraint("Products", "Discontinued", ComparisonOperator.Eq, false);

    [Fact]
    public void Projects_OnSelectedFields_AndDropsAnnotations()
    {
        var query = Parse("QueryProducts", """{"select":"ProductName"}""");
        var response = JsonElement.Parse("""
            {"@odata.context":"x","value":[{"@odata.etag":"W/1","ProductID":1,"ProductName":"Chai","UnitPrice":18.0,"Secret":"s"}]}
            """);

        var result = ODataResponseGuard.Apply(query, [], response, Root);

        result.Content.GetRawText().ShouldBe("""{"items":[{"ProductName":"Chai"}]}""");
    }

    [Fact]
    public void Count_IsReturnedOnlyWhenRequested()
    {
        var response = JsonElement.Parse("""{"@odata.count":77,"value":[]}""");

        ODataResponseGuard.Apply(Parse("QueryProducts", """{"count":true}"""), [], response, Root).Content.GetProperty("count").GetInt64().ShouldBe(77);
        ODataResponseGuard.Apply(Parse("QueryProducts", "{}"), [], response, Root).Content.TryGetProperty("count", out _).ShouldBeFalse();
    }

    [Theory]
    [InlineData("Products?$select=ProductID&$skiptoken=20", "20")]
    [InlineData("https://northwind.test/V4/Northwind.svc/Customers?$skiptoken='ERNSH'", "'ERNSH'")]
    [InlineData("Order_Details?$skiptoken=10436,75", "10436,75")]
    public void NextLink_InsideService_BecomesCursor(string nextLink, string token)
    {
        var response = JsonElement.Parse(JsonSerializer.Serialize(new Envelope { NextLink = nextLink }));

        var cursor = ODataResponseGuard.Apply(Parse("QueryProducts", "{}"), [], response, Root).Content.GetProperty("cursor").GetString()!;

        ODataCursor.TryDecode(cursor, out var decoded).ShouldBeTrue();
        decoded.ShouldBe(token);
        cursor.ShouldNotContain("http");
    }

    [Theory]
    [InlineData("https://evil.test/V4/Northwind.svc/Products?$skiptoken=20")]
    [InlineData("http://northwind.test/V4/Northwind.svc/Products?$skiptoken=20")]
    [InlineData("https://northwind.test:8443/V4/Northwind.svc/Products?$skiptoken=20")]
    [InlineData("https://northwind.test/other/Products?$skiptoken=20")]
    [InlineData("//evil.test/x?$skiptoken=20")]
    public void NextLink_OutsideService_FailsClosed(string nextLink)
    {
        var response = JsonElement.Parse(JsonSerializer.Serialize(new Envelope { NextLink = nextLink }));

        Should.Throw<ODataEnforcementException>(() => ODataResponseGuard.Apply(Parse("QueryProducts", "{}"), [], response, Root));
    }

    [Fact]
    public void NextLink_WithUnsupportedSkipToken_FailsClosed()
    {
        var response = JsonElement.Parse(JsonSerializer.Serialize(new Envelope { NextLink = "Products?$skiptoken=%3Cscript%3E" }));

        Should.Throw<ODataEnforcementException>(() => ODataResponseGuard.Apply(Parse("QueryProducts", "{}"), [], response, Root));
    }

    [Fact]
    public void RowViolatingConstraint_FailsClosed()
    {
        var response = JsonElement.Parse("""{"value":[{"ProductID":1,"Discontinued":false},{"ProductID":5,"Discontinued":true}]}""");

        Should.Throw<ODataEnforcementException>(() => ODataResponseGuard.Apply(Parse("QueryProducts", "{}"), [NotDiscontinued], response, Root));
    }

    [Fact]
    public void RowWithoutConstraintField_IsNotJudged()
    {
        var response = JsonElement.Parse("""{"value":[{"ProductName":"Chai"}]}""");

        ODataResponseGuard.Apply(Parse("QueryProducts", """{"select":"ProductName"}"""), [NotDiscontinued], response, Root)
            .Content.GetProperty("items").GetArrayLength().ShouldBe(1);
    }

    [Fact]
    public void ExpandedRows_AreProjectedAndChecked()
    {
        var query = Parse("QueryProducts", """{"select":"ProductName","expand":"Order_Details($select=Quantity)"}""");
        var response = JsonElement.Parse("""{"value":[{"ProductName":"Chai","Order_Details":[{"Quantity":12,"UnitPrice":14.4}]}]}""");

        ODataResponseGuard.Apply(query, [], response, Root).Content.GetRawText()
            .ShouldBe("""{"items":[{"ProductName":"Chai","Order_Details":[{"Quantity":12}]}]}""");
        Should.Throw<ODataEnforcementException>(() =>
            ODataResponseGuard.Apply(query, [Constraint("Order_Details", "Quantity", ComparisonOperator.In, 1, 2)], response, Root));
    }

    [Fact]
    public void KeyAccess_ZeroRowsIsNotFound_OneRowIsTheItem_MoreFailsClosed()
    {
        var query = Parse("GetProduct", """{"id":1,"select":"ProductName"}""");

        ODataResponseGuard.Apply(query, [], JsonElement.Parse("""{"value":[]}"""), Root).IsNotFound.ShouldBeTrue();
        ODataResponseGuard.Apply(query, [], JsonElement.Parse("""{"value":[{"ProductName":"Chai","UnitPrice":1}]}"""), Root)
            .Content.GetRawText().ShouldBe("""{"ProductName":"Chai"}""");
        Should.Throw<ODataEnforcementException>(() =>
            ODataResponseGuard.Apply(query, [], JsonElement.Parse("""{"value":[{"ProductName":"a"},{"ProductName":"b"}]}"""), Root));
    }

    [Theory]
    [InlineData("""[]""")]
    [InlineData("""{"value":{}}""")]
    [InlineData("""{"value":[1]}""")]
    [InlineData("""{"error":{"message":"x"}}""")]
    public void UnexpectedShapes_FailClosed(string json)
    {
        Should.Throw<ODataEnforcementException>(() => ODataResponseGuard.Apply(Parse("QueryProducts", "{}"), [], JsonElement.Parse(json), Root));
    }

    private sealed class Envelope
    {
        [System.Text.Json.Serialization.JsonPropertyName("value")]
        public object[] Value { get; init; } = [];

        [System.Text.Json.Serialization.JsonPropertyName("@odata.nextLink")]
        public string? NextLink { get; init; }
    }
}
