using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.Json;

namespace McpAuthGateway.Samples.NorthwindApi.Security;

/// <summary>
/// Turns a row predicate of the PDP (<c>property</c> with <c>eq</c>/<c>ne</c>/<c>in</c>, <c>and</c>, <c>or</c>,
/// <c>not</c>) into a filter for the service's own rows. Anything it does not understand throws
/// <see cref="PdpException"/>, so an unreadable constraint refuses the request instead of being dropped.
/// </summary>
public static class RowFilter
{
    private const int MaxDepth = 8;

    public static Func<T, bool> Compile<T>(JsonElement predicate) => Compile<T>(predicate, 1);

    private static Func<T, bool> Compile<T>(JsonElement predicate, int depth)
    {
        if (depth > MaxDepth || predicate.ValueKind != JsonValueKind.Object)
        {
            throw Invalid();
        }

        var members = predicate.EnumerateObject().ToList();
        if (members.Count == 1)
        {
            return Combine<T>(members[0], depth);
        }

        var property = members.Find(m => m.Name == "property").Value;
        if (members.Count != 2 || property.ValueKind != JsonValueKind.String)
        {
            throw Invalid();
        }

        return Compare<T>(property.GetString()!, members.Find(m => m.Name != "property"));
    }

    private static Func<T, bool> Combine<T>(JsonProperty member, int depth)
    {
        switch (member.Name)
        {
            case "not":
                var inner = Compile<T>(member.Value, depth + 1);
                return row => !inner(row);
            case "and":
                var all = CompileAll<T>(member.Value, depth);
                return row => all.TrueForAll(p => p(row));
            case "or":
                var any = CompileAll<T>(member.Value, depth);
                return row => any.Exists(p => p(row));
            default:
                throw Invalid();
        }
    }

    private static Func<T, bool> Compare<T>(string property, JsonProperty comparison)
    {
        var field = typeof(T).GetProperty(property) ?? throw Invalid();
        switch (comparison.Name)
        {
            case "eq":
                var expected = Operand(comparison.Value, field.PropertyType);
                return row => Equals(field.GetValue(row), expected);
            case "ne":
                var excluded = Operand(comparison.Value, field.PropertyType);
                return row => !Equals(field.GetValue(row), excluded);
            case "in" when comparison.Value.ValueKind == JsonValueKind.Array:
                var allowed = comparison.Value.EnumerateArray().Select(v => Operand(v, field.PropertyType)).ToList();
                return row => allowed.Contains(field.GetValue(row)!);
            default:
                throw Invalid();
        }
    }

    private static List<Func<T, bool>> CompileAll<T>(JsonElement predicates, int depth) =>
        predicates.ValueKind == JsonValueKind.Array && predicates.GetArrayLength() > 0
            ? predicates.EnumerateArray().Select(p => Compile<T>(p, depth + 1)).ToList()
            : throw Invalid();

    private static object Operand(JsonElement value, Type type)
    {
        try
        {
            return value.Deserialize(Nullable.GetUnderlyingType(type) ?? type) ?? throw Invalid();
        }
        catch (JsonException)
        {
            throw Invalid();
        }
    }

    private static PdpException Invalid() => new("The PDP returned a row constraint the service cannot apply.");
}
