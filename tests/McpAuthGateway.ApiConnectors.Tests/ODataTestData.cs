using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.Json;
using System.Web;
using McpAuthGateway.ApiConnectors.Northwind;
using McpAuthGateway.ApiConnectors.OData;
using McpAuthGateway.Core.Authorization;

namespace McpAuthGateway.ApiConnectors.Tests;

internal static class ODataTestData
{
    public static ODataToolBinding Binding(string operation) => NorthwindModel.Operations[operation];

    public static ODataQuery Parse(string operation, string argumentsJson) =>
        ODataQuery.Parse(NorthwindModel.Slice, Binding(operation), JsonElement.Parse(argumentsJson));

    public static RowConstraint Constraint(string entitySet, string property, ComparisonOperator op, params object[] values) =>
        new(entitySet, new ComparisonPredicate(property, op, values));

    /// <summary>Decoded query options of a relative URI such as <c>Products?$filter=…</c>.</summary>
    public static Dictionary<string, string> Options(string relativeUri)
    {
        var index = relativeUri.IndexOf('?', StringComparison.Ordinal);
        var parsed = HttpUtility.ParseQueryString(index < 0 ? string.Empty : relativeUri[(index + 1)..]);
        return parsed.AllKeys.Where(k => k is not null).ToDictionary(k => k!, k => parsed[k]!);
    }

    public static string PathOf(string relativeUri) => relativeUri.Split('?')[0];

    public static string Attributes(ODataQuery query) =>
        string.Join(" ", query.Footprint.Attributes.Select(a => $"{a.EntityType}.{a.Property}:{a.Usage}:{a.RequiredAction}").Order(StringComparer.Ordinal));
}
