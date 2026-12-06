using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Text.Json;
using System.Web;
using McpAuthGateway.Core.Authorization;
using McpAuthGateway.Core.Connectors;

namespace McpAuthGateway.ApiConnectors.OData;

/// <summary>
/// Safety net behind the query rewriting: projects the downstream response onto the requested fields, drops OData
/// annotations, checks every row against the row constraints, turns <c>@odata.nextLink</c> into a cursor (same service only) and
/// shapes the compact result <c>{ items, count?, cursor? }</c>.
/// </summary>
public static class ODataResponseGuard
{
    public static ConnectorResult Apply(ODataQuery query, IReadOnlyList<RowConstraint> constraints, JsonElement response, Uri serviceRoot)
    {
        ArgumentNullException.ThrowIfNull(query);
        ArgumentNullException.ThrowIfNull(constraints);
        ArgumentNullException.ThrowIfNull(serviceRoot);
        if (response.ValueKind != JsonValueKind.Object || !response.TryGetProperty("value", out var value) || value.ValueKind != JsonValueKind.Array)
        {
            throw new ODataEnforcementException("Unexpected response shape from the downstream service.");
        }

        var rows = value.EnumerateArray().ToList();
        if (query.Binding.Kind == ODataOperationKind.GetByKey)
        {
            return rows.Count switch
            {
                0 => ConnectorResult.NotFound,
                1 => new ConnectorResult(Write(w => WriteRow(w, query, constraints, rows[0]))),
                _ => throw new ODataEnforcementException("Key access returned more than one row."),
            };
        }

        string? cursor = null;
        if (response.TryGetProperty("@odata.nextLink", out var nextLink) && nextLink.ValueKind == JsonValueKind.String)
        {
            cursor = CursorFromNextLink(nextLink.GetString()!, serviceRoot);
        }

        return new ConnectorResult(Write(writer =>
        {
            writer.WriteStartObject();
            writer.WriteStartArray("items");
            foreach (var row in rows)
            {
                WriteRow(writer, query, constraints, row);
            }

            writer.WriteEndArray();
            if (query.Count && response.TryGetProperty("@odata.count", out var count) && count.ValueKind == JsonValueKind.Number)
            {
                writer.WriteNumber("count", count.GetInt64());
            }

            if (cursor is not null)
            {
                writer.WriteString("cursor", cursor);
            }

            writer.WriteEndObject();
        }));
    }

    /// <summary>Accepts a next link only if it stays inside <paramref name="serviceRoot"/>; returns the cursor or null.</summary>
    public static string? CursorFromNextLink(string nextLink, Uri serviceRoot)
    {
        ArgumentNullException.ThrowIfNull(serviceRoot);
        if (!Uri.TryCreate(serviceRoot, nextLink, out var absolute)
            || !string.Equals(absolute.Scheme, serviceRoot.Scheme, StringComparison.OrdinalIgnoreCase)
            || !string.Equals(absolute.Host, serviceRoot.Host, StringComparison.OrdinalIgnoreCase)
            || absolute.Port != serviceRoot.Port
            || !absolute.AbsolutePath.StartsWith(serviceRoot.AbsolutePath, StringComparison.Ordinal))
        {
            throw new ODataEnforcementException("The downstream next link points outside the configured service.");
        }

        var options = HttpUtility.ParseQueryString(absolute.Query);
        var token = options["$skiptoken"];
        if (token is null)
        {
            return null;
        }

        if (!ODataCursor.TryParseNumber(options["$top"], out var top) || !ODataCursor.TryParseNumber(options["$skip"], out var skip))
        {
            throw new ODataEnforcementException("The downstream next link has an invalid $top or $skip.");
        }

        return ODataCursor.Encode(token, top, skip);
    }

    private static void WriteRow(Utf8JsonWriter writer, ODataQuery query, IReadOnlyList<RowConstraint> constraints, JsonElement row)
    {
        CheckRow(row, query.Set.Name, constraints);
        writer.WriteStartObject();
        WriteProperties(writer, row, query.SelectedProperties);
        foreach (var expansion in query.Expansions)
        {
            if (!row.TryGetProperty(expansion.Name, out var related))
            {
                continue;
            }

            writer.WritePropertyName(expansion.Name);
            switch (related.ValueKind)
            {
                case JsonValueKind.Array when expansion.IsCollection:
                    writer.WriteStartArray();
                    foreach (var item in related.EnumerateArray())
                    {
                        CheckRow(item, expansion.TargetEntitySet, constraints);
                        writer.WriteStartObject();
                        WriteProperties(writer, item, expansion.Properties);
                        writer.WriteEndObject();
                    }

                    writer.WriteEndArray();
                    break;
                case JsonValueKind.Object when !expansion.IsCollection:
                    CheckRow(related, expansion.TargetEntitySet, constraints);
                    writer.WriteStartObject();
                    WriteProperties(writer, related, expansion.Properties);
                    writer.WriteEndObject();
                    break;
                case JsonValueKind.Null:
                    writer.WriteNullValue();
                    break;
                default:
                    throw new ODataEnforcementException($"Unexpected shape of expanded '{expansion.Name}'.");
            }
        }

        writer.WriteEndObject();
    }

    private static void WriteProperties(Utf8JsonWriter writer, JsonElement row, IReadOnlyList<string> allowed)
    {
        if (row.ValueKind != JsonValueKind.Object)
        {
            throw new ODataEnforcementException("Unexpected row shape from the downstream service.");
        }

        foreach (var name in allowed)
        {
            if (row.TryGetProperty(name, out var value))
            {
                writer.WritePropertyName(name);
                value.WriteTo(writer);
            }
        }
    }

    /// <summary>
    /// A row passes only if every constraint evaluates to <c>true</c>. The query always requests the constraint fields
    /// (see <see cref="ODataQuery.BuildRelativeUri"/>), so a missing field means the service did not answer the query
    /// that was sent, and the row cannot be judged: fail closed.
    /// </summary>
    private static void CheckRow(JsonElement row, string entitySet, IReadOnlyList<RowConstraint> constraints)
    {
        foreach (var constraint in constraints.Where(c => c.EntityType == entitySet))
        {
            if (Evaluate(constraint.Predicate, row) != true)
            {
                throw new ODataEnforcementException($"The downstream service returned a {entitySet} row outside the permitted row constraint.");
            }
        }
    }

    /// <summary>Three-valued: null when a referenced property is missing from the row.</summary>
    private static bool? Evaluate(RowPredicate predicate, JsonElement row) => predicate switch
    {
        ComparisonPredicate comparison => Compare(comparison, row),
        AndPredicate and => and.Operands.Select(o => Evaluate(o, row)).ToList() is var results && results.Contains(false) ? false : results.All(r => r == true) ? true : null,
        OrPredicate or => or.Operands.Select(o => Evaluate(o, row)).ToList() is var results && results.Contains(true) ? true : results.All(r => r == false) ? false : null,
        NotPredicate not => !Evaluate(not.Operand, row),
    };

    private static bool? Compare(ComparisonPredicate comparison, JsonElement row)
    {
        if (row.ValueKind != JsonValueKind.Object || !row.TryGetProperty(comparison.Property, out var actual))
        {
            return null;
        }

        var matches = comparison.Values.Any(expected => ValueEquals(actual, expected));
        return comparison.Operator switch
        {
            ComparisonOperator.Ne => !matches,
            _ => matches,
        };
    }

    private static bool ValueEquals(JsonElement actual, object? expected)
    {
        if (expected is JsonElement json)
        {
            expected = json.ValueKind switch
            {
                JsonValueKind.String => json.GetString(),
                JsonValueKind.Number => json.GetDecimal(),
                JsonValueKind.True => true,
                JsonValueKind.False => false,
                _ => null,
            };
        }

        return (actual.ValueKind, expected) switch
        {
            (JsonValueKind.Null, null) => true,
            (JsonValueKind.String, string text) => string.Equals(actual.GetString(), text, StringComparison.Ordinal),
            (JsonValueKind.True, bool flag) => flag,
            (JsonValueKind.False, bool flag) => !flag,
            (JsonValueKind.Number, _) when expected is not null and not string and not bool =>
                actual.GetDecimal() == Convert.ToDecimal(expected, CultureInfo.InvariantCulture),
            _ => false,
        };
    }

    private static JsonElement Write(Action<Utf8JsonWriter> write)
    {
        using var stream = new MemoryStream();
        using (var writer = new Utf8JsonWriter(stream))
        {
            write(writer);
        }

        using var document = JsonDocument.Parse(stream.ToArray());
        return document.RootElement.Clone();
    }
}
