using System;
using System.Collections.Generic;
using System.Linq;
using System.Net.Http;
using System.Text.Json;
using System.Threading.Tasks;
using McpAuthGateway.ApiConnectors.Northwind;
using McpAuthGateway.ApiConnectors.OData;
using McpAuthGateway.Core.Authorization;
using McpAuthGateway.Core.Connectors;
using McpAuthGateway.Core.Identity;
using Microsoft.Extensions.Logging.Abstractions;
using Shouldly;
using Xunit;

namespace McpAuthGateway.ApiConnectors.Tests;

/// <summary>
/// Smoke test against the public Northwind service (no availability guarantee, read-only).
/// Runs only when <c>MCPGW_NORTHWIND_EXTERNAL=1</c>; excluded from the blocking CI.
/// </summary>
[Trait("Category", "External")]
public sealed class NorthwindExternalTests
{
    [Fact]
    public async Task PublicService_AcceptsRewrittenQueries()
    {
        Assert.SkipUnless(Environment.GetEnvironmentVariable("MCPGW_NORTHWIND_EXTERNAL") == "1", "MCPGW_NORTHWIND_EXTERNAL is not set.");
        using var http = new HttpClient { BaseAddress = new Uri(new NorthwindOptions().BaseUrl), Timeout = TimeSpan.FromSeconds(30) };
        var connector = NorthwindConnector.Create(() => http, ODataConnectorAuth.Anonymous, NullLogger.Instance);
        var subject = new Subject("https://idp.test/", "smoke", null, "smoke", new HashSet<string>(), new HashSet<string>());
        var arguments = ODataQuery.Parse(NorthwindModel.Slice, NorthwindModel.Operations["QueryProducts"], JsonElement.Parse(
            """{"filter":"Discontinued eq true or UnitPrice gt 50","select":"ProductName,UnitPrice,Discontinued","expand":"Order_Details($select=Quantity)","count":true}""")).ToNormalizedArguments();
        var constraint = new RowConstraint("Products", new ComparisonPredicate("Discontinued", ComparisonOperator.Eq, [false]));

        var result = await connector.InvokeAsync(new ConnectorCall("QueryProducts", arguments, subject, [constraint]), TestContext.Current.CancellationToken);

        var items = result.Content.GetProperty("items").EnumerateArray().ToList();
        items.ShouldNotBeEmpty();
        items.ShouldAllBe(i => !i.GetProperty("Discontinued").GetBoolean() && i.GetProperty("UnitPrice").GetDecimal() > 50);
        result.Content.GetProperty("count").GetInt32().ShouldBe(items.Count);
    }
}
