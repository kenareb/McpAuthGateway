using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text.Json;
using McpAuthGateway.Core.Authorization;

namespace McpAuthGateway.AuthAdapters.InMemory;

/// <summary>Rights of one role: granted actions and row predicates per entity type.</summary>
public sealed record InMemoryRole(string Name, IReadOnlySet<string> Actions, IReadOnlyDictionary<string, RowPredicate> Rows);

/// <summary>Thrown when a policy document is malformed or refers to unknown constraint targets.</summary>
public sealed class InvalidPolicyException : Exception
{
    public InvalidPolicyException()
    {
    }

    public InvalidPolicyException(string message)
        : base(message)
    {
    }

    public InvalidPolicyException(string message, Exception innerException)
        : base(message, innerException)
    {
    }
}

/// <summary>
/// Policy of the reference PDP, loaded from JSON and validated strictly: unknown members, empty actions,
/// malformed predicates and (with a target check) unknown entity types or properties fail the load.
/// </summary>
/// <remarks>
/// <code>
/// { "roles": { "viewer": { "actions": ["article:list"], "rows": { "Products": { "property": "Discontinued", "eq": false } } } } }
/// </code>
/// Predicates: <c>{ "property": p, "eq" | "ne": value }</c>, <c>{ "property": p, "in": [values] }</c>,
/// <c>{ "and": [predicates] }</c>, <c>{ "or": [predicates] }</c>, <c>{ "not": predicate }</c>.
/// Values are strings, booleans or numbers.
/// </remarks>
public sealed class InMemoryPolicy
{
    private const int MaxPredicateDepth = 8;

    private InMemoryPolicy(IReadOnlyDictionary<string, InMemoryRole> roles, string version)
    {
        Roles = roles;
        Version = version;
    }

    public IReadOnlyDictionary<string, InMemoryRole> Roles { get; }

    /// <summary><c>sha256:</c> plus the hash of the policy document.</summary>
    public string Version { get; }

    /// <param name="isKnownTarget">Optional check <c>(entityType, property) → known</c> for every constrained property.</param>
    public static InMemoryPolicy Load(string path, Func<string, string, bool>? isKnownTarget = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(path);
        byte[] bytes;
        try
        {
            bytes = File.ReadAllBytes(path);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            throw new InvalidPolicyException($"Policy file '{path}' cannot be read.", ex);
        }

        return Parse(bytes, isKnownTarget);
    }

    public static InMemoryPolicy Parse(ReadOnlySpan<byte> json, Func<string, string, bool>? isKnownTarget = null)
    {
        var version = "sha256:" + Convert.ToHexStringLower(SHA256.HashData(json));
        JsonDocument document;
        try
        {
            document = JsonDocument.Parse(json.ToArray(), new JsonDocumentOptions { CommentHandling = JsonCommentHandling.Skip, AllowTrailingCommas = false });
        }
        catch (JsonException ex)
        {
            throw new InvalidPolicyException("Policy is not valid JSON.", ex);
        }

        using (document)
        {
            var errors = new List<string>();
            var roles = ReadRoles(document.RootElement, errors);
            if (isKnownTarget is not null)
            {
                foreach (var role in roles.Values)
                {
                    foreach (var (entity, predicate) in role.Rows)
                    {
                        foreach (var property in Properties(predicate).Distinct(StringComparer.Ordinal))
                        {
                            if (!isKnownTarget(entity, property))
                            {
                                errors.Add($"roles.{role.Name}.rows.{entity}: unknown constraint target '{entity}.{property}'.");
                            }
                        }
                    }
                }
            }

            return errors.Count == 0
                ? new InMemoryPolicy(roles, version)
                : throw new InvalidPolicyException("Invalid policy: " + string.Join(" ", errors));
        }
    }

    private static Dictionary<string, InMemoryRole> ReadRoles(JsonElement root, List<string> errors)
    {
        var roles = new Dictionary<string, InMemoryRole>(StringComparer.Ordinal);
        if (root.ValueKind != JsonValueKind.Object)
        {
            errors.Add("The policy must be a JSON object.");
            return roles;
        }

        CheckMembers(root, "policy", errors, "roles", "description");
        if (!root.TryGetProperty("roles", out var rolesElement) || rolesElement.ValueKind != JsonValueKind.Object)
        {
            errors.Add("policy.roles must be an object.");
            return roles;
        }

        foreach (var roleProperty in rolesElement.EnumerateObject())
        {
            var path = "roles." + roleProperty.Name;
            var role = roleProperty.Value;
            if (string.IsNullOrWhiteSpace(roleProperty.Name) || role.ValueKind != JsonValueKind.Object)
            {
                errors.Add($"{path} must be an object with a non-empty name.");
                continue;
            }

            CheckMembers(role, path, errors, "actions", "rows", "description");
            var actions = ReadActions(role, path, errors);
            var rows = new Dictionary<string, RowPredicate>(StringComparer.Ordinal);
            if (role.TryGetProperty("rows", out var rowsElement))
            {
                if (rowsElement.ValueKind != JsonValueKind.Object)
                {
                    errors.Add($"{path}.rows must be an object.");
                }
                else
                {
                    foreach (var row in rowsElement.EnumerateObject())
                    {
                        if (ReadPredicate(row.Value, $"{path}.rows.{row.Name}", 0, errors) is { } predicate)
                        {
                            rows[row.Name] = predicate;
                        }
                    }
                }
            }

            if (!roles.TryAdd(roleProperty.Name, new InMemoryRole(roleProperty.Name, actions, rows)))
            {
                errors.Add($"{path} is defined more than once.");
            }
        }

        return roles;
    }

    private static HashSet<string> ReadActions(JsonElement role, string path, List<string> errors)
    {
        var actions = new HashSet<string>(StringComparer.Ordinal);
        if (!role.TryGetProperty("actions", out var element) || element.ValueKind != JsonValueKind.Array)
        {
            errors.Add($"{path}.actions must be an array.");
            return actions;
        }

        foreach (var action in element.EnumerateArray())
        {
            if (action.ValueKind != JsonValueKind.String || string.IsNullOrWhiteSpace(action.GetString()))
            {
                errors.Add($"{path}.actions must contain non-empty strings.");
                continue;
            }

            actions.Add(action.GetString()!);
        }

        return actions;
    }

    private static RowPredicate? ReadPredicate(JsonElement element, string path, int depth, List<string> errors)
    {
        if (depth > MaxPredicateDepth)
        {
            errors.Add($"{path} is nested too deeply.");
            return null;
        }

        if (element.ValueKind != JsonValueKind.Object)
        {
            errors.Add($"{path} must be an object.");
            return null;
        }

        var names = element.EnumerateObject().Select(p => p.Name).ToList();
        if (names.Contains("property"))
        {
            if (ReadComparison(element, path, names, errors) is { } comparison)
            {
                return comparison;
            }

            return null;
        }

        if (names.Count != 1)
        {
            errors.Add($"{path} must have exactly one of 'and', 'or', 'not' or a 'property' comparison.");
            return null;
        }

        var operand = element.GetProperty(names[0]);
        switch (names[0])
        {
            case "and" or "or":
                if (operand.ValueKind != JsonValueKind.Array || operand.GetArrayLength() == 0)
                {
                    errors.Add($"{path}.{names[0]} must be a non-empty array.");
                    return null;
                }

                var operands = operand.EnumerateArray().Select((o, i) => ReadPredicate(o, $"{path}.{names[0]}[{i}]", depth + 1, errors)).ToList();
                if (operands.Any(o => o is null))
                {
                    return null;
                }

                var list = operands.Select(o => o!.Value).ToList();
                return names[0] == "and" ? new AndPredicate(list) : new OrPredicate(list);
            case "not":
                if (ReadPredicate(operand, path + ".not", depth + 1, errors) is { } inner)
                {
                    return new NotPredicate(inner);
                }

                return null;
            default:
                errors.Add($"{path} has unknown member '{names[0]}'.");
                return null;
        }
    }

    private static ComparisonPredicate? ReadComparison(JsonElement element, string path, List<string> names, List<string> errors)
    {
        var property = element.GetProperty("property");
        var operators = names.Where(n => n != "property").ToList();
        if (property.ValueKind != JsonValueKind.String || string.IsNullOrWhiteSpace(property.GetString()))
        {
            errors.Add($"{path}.property must be a non-empty string.");
            return null;
        }

        if (operators.Count != 1)
        {
            errors.Add($"{path} must have exactly one of 'eq', 'ne' or 'in'.");
            return null;
        }

        var value = element.GetProperty(operators[0]);
        ComparisonOperator op;
        List<JsonElement> raw;
        switch (operators[0])
        {
            case "eq":
                op = ComparisonOperator.Eq;
                raw = [value];
                break;
            case "ne":
                op = ComparisonOperator.Ne;
                raw = [value];
                break;
            case "in" when value.ValueKind == JsonValueKind.Array:
                op = ComparisonOperator.In;
                raw = value.EnumerateArray().ToList();
                break;
            case "in":
                errors.Add($"{path}.in must be an array.");
                return null;
            default:
                errors.Add($"{path} has unknown member '{operators[0]}'.");
                return null;
        }

        var values = new List<object>(raw.Count);
        foreach (var item in raw)
        {
            object? converted = item.ValueKind switch
            {
                JsonValueKind.String => item.GetString()!,
                JsonValueKind.True => true,
                JsonValueKind.False => false,
                JsonValueKind.Number when item.TryGetDecimal(out var number) => number,
                _ => null,
            };

            if (converted is null)
            {
                errors.Add($"{path}: values must be strings, booleans or numbers.");
                return null;
            }

            values.Add(converted);
        }

        return new ComparisonPredicate(property.GetString()!, op, values);
    }

    private static void CheckMembers(JsonElement element, string path, List<string> errors, params string[] allowed)
    {
        foreach (var member in element.EnumerateObject().Where(m => !allowed.Contains(m.Name, StringComparer.Ordinal)))
        {
            errors.Add($"{path} has unknown member '{member.Name}'.");
        }
    }

    private static IEnumerable<string> Properties(RowPredicate predicate) => predicate switch
    {
        ComparisonPredicate comparison => [comparison.Property],
        AndPredicate and => and.Operands.SelectMany(Properties),
        OrPredicate or => or.Operands.SelectMany(Properties),
        NotPredicate not => Properties(not.Operand),
    };
}
