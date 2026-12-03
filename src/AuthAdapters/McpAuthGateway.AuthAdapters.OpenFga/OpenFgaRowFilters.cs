using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text.Json;
using McpAuthGateway.AuthAdapters.Template;
using McpAuthGateway.Core.Authorization;

namespace McpAuthGateway.AuthAdapters.OpenFga;

/// <summary>A row filter: the entity type it restricts and the predicate the connector merges into the query.</summary>
public sealed record OpenFgaRowFilter(string Id, string EntityType, RowPredicate Predicate);

/// <summary>
/// Predicates of the row filters. OpenFGA stores relations, not predicates: it decides which <c>row_filter:&lt;id&gt;</c>
/// objects apply to a role, and this file says what each id means. Loaded strictly: unknown members, malformed
/// predicates, ids OpenFGA cannot store and (with a target check) unknown entity types or properties fail the load.
/// </summary>
/// <remarks>
/// <code>
/// { "rowFilters": { "products_active": { "entity": "Products", "predicate": { "property": "Discontinued", "eq": false } } } }
/// </code>
/// Predicates have the shape of <see cref="PdpWireFormat"/> (and the InMemory policy file).
/// </remarks>
public sealed class OpenFgaRowFilters
{
    private OpenFgaRowFilters(IReadOnlyDictionary<string, OpenFgaRowFilter> filters) => Filters = filters;

    public static OpenFgaRowFilters Empty { get; } = new(new Dictionary<string, OpenFgaRowFilter>(StringComparer.Ordinal));

    public IReadOnlyDictionary<string, OpenFgaRowFilter> Filters { get; }

    /// <param name="isKnownTarget">Optional check <c>(entityType, property) → known</c> for every filtered property.</param>
    public static OpenFgaRowFilters Load(string path, Func<string, string, bool>? isKnownTarget = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(path);
        byte[] bytes;
        try
        {
            bytes = File.ReadAllBytes(path);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            throw new InvalidDataException($"Row filter file '{path}' cannot be read.", ex);
        }

        return Parse(bytes, isKnownTarget);
    }

    public static OpenFgaRowFilters Parse(ReadOnlySpan<byte> json, Func<string, string, bool>? isKnownTarget = null)
    {
        JsonDocument document;
        try
        {
            document = JsonDocument.Parse(json.ToArray(), new JsonDocumentOptions { CommentHandling = JsonCommentHandling.Skip });
        }
        catch (JsonException ex)
        {
            throw new InvalidDataException("Row filter file is not valid JSON.", ex);
        }

        using (document)
        {
            var errors = new List<string>();
            var filters = new Dictionary<string, OpenFgaRowFilter>(StringComparer.Ordinal);
            var root = document.RootElement;
            if (root.ValueKind != JsonValueKind.Object || !root.TryGetProperty("rowFilters", out var list) || list.ValueKind != JsonValueKind.Object)
            {
                throw new InvalidDataException("Invalid row filters: the file must be an object with a 'rowFilters' object.");
            }

            errors.AddRange(root.EnumerateObject().Where(m => m.Name is not ("rowFilters" or "description")).Select(m => $"Unknown member '{m.Name}'."));
            foreach (var item in list.EnumerateObject())
            {
                var path = "rowFilters." + item.Name;
                if (!FgaIds.TryEncode(item.Name, out _))
                {
                    errors.Add($"{path}: the id cannot be stored in OpenFGA.");
                    continue;
                }

                if (item.Value.ValueKind != JsonValueKind.Object)
                {
                    errors.Add($"{path} must be an object.");
                    continue;
                }

                errors.AddRange(item.Value.EnumerateObject().Where(m => m.Name is not ("entity" or "predicate" or "description")).Select(m => $"{path} has unknown member '{m.Name}'."));
                if (!item.Value.TryGetProperty("entity", out var entity) || entity.ValueKind != JsonValueKind.String || string.IsNullOrWhiteSpace(entity.GetString()))
                {
                    errors.Add($"{path}.entity must be a non-empty string.");
                    continue;
                }

                if (!item.Value.TryGetProperty("predicate", out var predicate) || !PdpWireFormat.TryParsePredicate(predicate, out var parsed))
                {
                    errors.Add($"{path}.predicate is missing or malformed.");
                    continue;
                }

                var filter = new OpenFgaRowFilter(item.Name, entity.GetString()!, parsed);
                if (isKnownTarget is not null)
                {
                    errors.AddRange(PdpWireFormat.Properties(parsed).Distinct(StringComparer.Ordinal)
                        .Where(p => !isKnownTarget(filter.EntityType, p))
                        .Select(p => $"{path}: unknown constraint target '{filter.EntityType}.{p}'."));
                }

                filters[item.Name] = filter;
            }

            return errors.Count == 0
                ? new OpenFgaRowFilters(filters)
                : throw new InvalidDataException("Invalid row filters: " + string.Join(" ", errors));
        }
    }
}

/// <summary>
/// Maps gateway names to OpenFGA object ids. OpenFGA ids must not contain <c>:</c>, <c>#</c> or whitespace, so
/// <c>:</c> becomes <c>.</c> (<c>article:list</c> → <c>article.list</c>). Names that already contain <c>.</c> or other
/// characters OpenFGA rejects are not representable; the adapter treats them as granting nothing.
/// </summary>
public static class FgaIds
{
    private const int MaxLength = 200;

    public static bool TryEncode(string? name, out string id)
    {
        id = string.Empty;
        if (string.IsNullOrEmpty(name) || name.Length > MaxLength || name.Any(c => c is '.' or '#' or '@' or '*' or '/' || char.IsWhiteSpace(c) || char.IsControl(c)))
        {
            return false;
        }

        id = name.Replace(':', '.');
        return true;
    }
}
