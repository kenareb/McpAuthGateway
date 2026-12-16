using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.Json;

namespace McpAuthGateway.Samples.NorthwindApi.Security;

/// <summary>
/// Which action an entity set and each of its fields require. This is the service's own classification of its data
/// (<c>access-model.json</c>); who holds which action is decided by the PDP.
/// </summary>
public static class AccessModel
{
    private static readonly Dictionary<string, EntitySetAccess> Sets = Load();

    public static IReadOnlyCollection<string> EntitySets => Sets.Keys;

    public static string ListAction(string entitySet) => Sets[entitySet].Action;

    /// <summary>Throws for a field without a classification, so that a forgotten field is never served.</summary>
    public static string FieldAction(string entitySet, string field) => Sets[entitySet].ActionByField[field];

    private static Dictionary<string, EntitySetAccess> Load()
    {
        using var stream = typeof(AccessModel).Assembly.GetManifestResourceStream("access-model.json")
            ?? throw new InvalidOperationException("Embedded access-model.json is missing.");
        using var json = JsonDocument.Parse(stream);
        return json.RootElement.EnumerateObject().ToDictionary(
            set => set.Name,
            set => new EntitySetAccess(
                set.Value.GetProperty("action").GetString()!,
                set.Value.GetProperty("fields").EnumerateObject()
                    .SelectMany(group => group.Value.EnumerateArray().Select(field => (Field: field.GetString()!, Action: group.Name)))
                    .ToDictionary(x => x.Field, x => x.Action, StringComparer.Ordinal)),
            StringComparer.Ordinal);
    }

    private sealed record EntitySetAccess(string Action, Dictionary<string, string> ActionByField);
}
