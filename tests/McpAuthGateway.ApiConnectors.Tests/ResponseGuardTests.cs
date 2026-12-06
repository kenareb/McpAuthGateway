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

    // The query always requests the constraint fields, so a row without them cannot be judged and fails closed.
    [Theory]
    [InlineData("""{"value":[{"ProductName":"Chai"}]}""")]
    [InlineData("""{"value":[{"ProductName":"Chai","Discontinued":null}]}""")]
    public void RowWithoutConstraintField_FailsClosed(string json)
    {
        var response = JsonElement.Parse(json);

        Should.Throw<ODataEnforcementException>(() =>
            ODataResponseGuard.Apply(Parse("QueryProducts", """{"select":"ProductName"}"""), [NotDiscontinued], response, Root));
    }

    [Fact]
    public void ConstraintField_IsCheckedButNotReturned()
    {
        var response = JsonElement.Parse("""{"value":[{"ProductName":"Chai","Discontinued":false}]}""");

        ODataResponseGuard.Apply(Parse("QueryProducts", """{"select":"ProductName"}"""), [NotDiscontinued], response, Root)
            .Content.GetRawText().ShouldBe("""{"items":[{"ProductName":"Chai"}]}""");
    }

    [Fact]
    public void NotOfMissingField_FailsClosed()
    {
        var notDiscontinued = new RowConstraint("Products", new NotPredicate(new ComparisonPredicate("Discontinued", ComparisonOperator.Eq, [true])));
        var response = JsonElement.Parse("""{"value":[{"ProductName":"Chai"}]}""");

        Should.Throw<ODataEnforcementException>(() =>
            ODataResponseGuard.Apply(Parse("QueryProducts", """{"select":"ProductName"}"""), [notDiscontinued], response, Root));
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
        Should.Throw<ODataEnforcementException>(() =>
            ODataResponseGuard.Apply(query, [Constraint("Order_Details", "Discount", ComparisonOperator.Eq, 0)], response, Root));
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

    [Fact]
    public void Expansion_MissingIsOmitted_NullIsKept_WrongShapeFailsClosed()
    {
        var query = Parse("QueryProducts", """{"select":"ProductName","expand":"Order_Details($select=Quantity)"}""");

        ODataResponseGuard.Apply(query, [], JsonElement.Parse("""{"value":[{"ProductName":"Chai"}]}"""), Root)
            .Content.GetRawText().ShouldBe("""{"items":[{"ProductName":"Chai"}]}""");
        ODataResponseGuard.Apply(query, [], JsonElement.Parse("""{"value":[{"ProductName":"Chai","Order_Details":null}]}"""), Root)
            .Content.GetRawText().ShouldBe("""{"items":[{"ProductName":"Chai","Order_Details":null}]}""");
        Should.Throw<ODataEnforcementException>(() =>
            ODataResponseGuard.Apply(query, [], JsonElement.Parse("""{"value":[{"ProductName":"Chai","Order_Details":{"Quantity":1}}]}"""), Root));
        Should.Throw<ODataEnforcementException>(() =>
            ODataResponseGuard.Apply(query, [], JsonElement.Parse("""{"value":[{"ProductName":"Chai","Order_Details":[7]}]}"""), Root));
    }

    [Fact]
    public void MalformedCountAndNextLink_AreIgnored()
    {
        var response = JsonElement.Parse("""{"@odata.count":"77","@odata.nextLink":42,"value":[]}""");

        ODataResponseGuard.Apply(Parse("QueryProducts", """{"count":true}"""), [], response, Root).Content.GetRawText()
            .ShouldBe("""{"items":[]}""");
    }

    [Theory]
    [InlineData("")]
    [InlineData("not base64 !")]
    [InlineData("djI6MjA")]
    [InlineData("djE6PHNjcmlwdD4")]
    public void Cursor_RejectsEmptyMalformedForeignAndUnsafeValues(string cursor)
    {
        // "djI6MjA" is "v2:20" (fields missing), "djE6PHNjcmlwdD4" is "v1:<script>" (old version, unsafe token).
        ODataCursor.TryDecode(cursor, out _).ShouldBeFalse();
        ODataCursor.TryDecode(new string('A', 401), out _).ShouldBeFalse();
    }

    [Theory]
    [InlineData("Products?$top=30&$skiptoken=70", "70", 30L, null)]
    [InlineData("Products?$top=50&$skip=3&$skiptoken=4", "4", 50L, 3L)]
    [InlineData("Products?$skiptoken=70", "70", null, null)]
    public void NextLink_TopAndSkip_TravelInTheCursor(string nextLink, string token, long? top, long? skip)
    {
        var cursor = ODataResponseGuard.CursorFromNextLink(nextLink, Root)!;

        ODataCursor.TryDecodePage(cursor, out var page).ShouldBeTrue();
        page.ShouldBe(new ODataPage(token, top, skip));
    }

    [Theory]
    [InlineData("Products?$top=-1&$skiptoken=70")]
    [InlineData("Products?$skip=1e3&$skiptoken=70")]
    [InlineData("Products?$top=9999999999&$skiptoken=70")]
    public void NextLink_InvalidTopOrSkip_FailsClosed(string nextLink)
    {
        Should.Throw<ODataEnforcementException>(() => ODataResponseGuard.CursorFromNextLink(nextLink, Root));
    }

    [Theory]
    [InlineData("v2:x:1:70")]
    [InlineData("v2:1:-2:70")]
    [InlineData("v2:1:2")]
    [InlineData("v2:1:2:70:5")]
    public void Cursor_RejectsMalformedPagingState(string text)
    {
        var cursor = System.Buffers.Text.Base64Url.EncodeToString(System.Text.Encoding.UTF8.GetBytes(text));

        ODataCursor.TryDecodePage(cursor, out _).ShouldBeFalse();
    }

    [Fact]
    public void NextLink_WithoutSkipToken_YieldsNoCursor()
    {
        ODataResponseGuard.CursorFromNextLink("Products?$top=5", Root).ShouldBeNull();
    }

    [Theory]
    [InlineData("""{"Discontinued":false,"UnitPrice":5}""", true)]
    [InlineData("""{"Discontinued":true,"UnitPrice":5}""", false)]
    [InlineData("""{"Discontinued":false,"UnitPrice":50}""", false)]
    [InlineData("""{"UnitPrice":50}""", false)]
    [InlineData("""{"UnitPrice":5}""", false)]
    public void CompositePredicates_AreEvaluatedThreeValued(string row, bool accepted)
    {
        // not Discontinued and not (UnitPrice in (50, 60)). A missing Discontinued leaves the result unknown, and an
        // unknown result fails closed: the query always requests the constraint fields.
        var predicate = new AndPredicate([
            new ComparisonPredicate("Discontinued", ComparisonOperator.Ne, [true]),
            new NotPredicate(new ComparisonPredicate("UnitPrice", ComparisonOperator.In, [50m, 60m])),
        ]);
        var response = JsonElement.Parse($$"""{"value":[{{row}}]}""");

        Accepts(new RowConstraint("Products", predicate), response).ShouldBe(accepted);
    }

    [Theory]
    [InlineData("""{"ProductName":"Chai","QuantityPerUnit":null}""", true)]
    [InlineData("""{"ProductName":"Tofu","QuantityPerUnit":"x"}""", false)]
    [InlineData("""{"ProductName":"Ikura","QuantityPerUnit":"x"}""", true)]
    [InlineData("""{"QuantityPerUnit":"x"}""", false)]
    [InlineData("""{"ProductName":"Ikura"}""", true)]
    [InlineData("""{"ProductName":1,"QuantityPerUnit":true}""", false)]
    public void OrPredicates_StringsAndNulls_AreCompared(string row, bool accepted)
    {
        var values = JsonElement.Parse("""["Chai","Ikura",null]""");
        var predicate = new OrPredicate([
            new ComparisonPredicate("QuantityPerUnit", ComparisonOperator.Eq, [values[2]]),
            new ComparisonPredicate("ProductName", ComparisonOperator.In, [values[0], values[1]]),
        ]);
        var response = JsonElement.Parse($$"""{"value":[{{row}}]}""");

        Accepts(new RowConstraint("Products", predicate), response).ShouldBe(accepted);
    }

    [Theory]
    [InlineData("""{"Discontinued":true,"UnitPrice":1}""", true)]
    [InlineData("""{"Discontinued":false,"UnitPrice":1}""", false)]
    [InlineData("""{"Discontinued":false,"UnitPrice":"1"}""", false)]
    public void JsonElementValues_AreUnwrapped(string row, bool accepted)
    {
        var values = JsonElement.Parse("""[true,1,{}]""");
        var predicate = new AndPredicate([
            new ComparisonPredicate("Discontinued", ComparisonOperator.Eq, [values[0]]),
            new ComparisonPredicate("UnitPrice", ComparisonOperator.In, [values[1], values[2]]),
        ]);
        var response = JsonElement.Parse($$"""{"value":[{{row}}]}""");

        Accepts(new RowConstraint("Products", predicate), response).ShouldBe(accepted);
    }

    private static bool Accepts(RowConstraint constraint, JsonElement response)
    {
        try
        {
            ODataResponseGuard.Apply(Parse("QueryProducts", "{}"), [constraint], response, Root);
            return true;
        }
        catch (ODataEnforcementException)
        {
            return false;
        }
    }

    private sealed class Envelope
    {
        [System.Text.Json.Serialization.JsonPropertyName("value")]
        public object[] Value { get; init; } = [];

        [System.Text.Json.Serialization.JsonPropertyName("@odata.nextLink")]
        public string? NextLink { get; init; }
    }
}
