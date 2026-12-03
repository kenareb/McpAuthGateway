using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.Json;
using McpAuthGateway.Core.Authorization;

namespace McpAuthGateway.AuthAdapters.Template;

/// <summary>
/// The gateway's neutral PDP wire format (JSON, camelCase). <see cref="HttpDecisionPoint"/> sends it as is; the OPA
/// adapter wraps it in <c>{"input": ...}</c> and the Rego policy answers in it; the OpenFGA adapter reads its row filter
/// predicates with <see cref="TryParsePredicate"/>.
/// </summary>
/// <remarks>
/// <code>
/// request  { "subject": { "issuer", "id", "tenant", "client", "scopes": [], "roles": [] },
///            "action": "article:list",
///            "resource": { "type", "id", "tenant" } | null,
///            "attributes": [ { "entity", "property", "usage", "action" } ] }
///
/// response { "decision": "permit" | "deny" | "indeterminate", "reason": "...", "policyVersion": "...",
///            "deniedAttributes": [ { "entity", "property" } ],
///            "constraints": [ { "entity": "Products", "predicate": { "property": "Discontinued", "eq": false } } ] }
/// </code>
/// Predicates: <c>{ "property", "eq" | "ne" | "in" }</c>, <c>{ "and": [...] }</c>, <c>{ "or": [...] }</c>,
/// <c>{ "not": {...} }</c>, the same shape as the InMemory policy file. Values stay <see cref="JsonElement"/>s; the
/// connector converts them to the property's type and fails closed on a mismatch.
/// </remarks>
public static class PdpWireFormat
{
    public const int MaxPredicateDepth = 8;

    /// <summary>
    /// Request body: only subject attributes, action, resource and attribute names; no raw tokens, no prompt text and no
    /// filter values leave the gateway. Scopes and roles are sorted, so equal requests serialize equally.
    /// </summary>
    public static object ToWire(AuthorizationRequest request)
    {
        ArgumentNullException.ThrowIfNull(request);
        return new
        {
            subject = new
            {
                issuer = request.Subject.Issuer,
                id = request.Subject.SubjectId,
                tenant = request.Subject.TenantId,
                client = request.Subject.ClientId,
                scopes = request.Subject.Scopes.Order(StringComparer.Ordinal).ToList(),
                roles = request.Subject.Roles.Order(StringComparer.Ordinal).ToList(),
            },
            action = request.Action,
            resource = request.Resource is { } r ? new { type = r.Type, id = r.Id, tenant = r.TenantId } : null,
            attributes = request.Attributes.Select(a => new { entity = a.EntityType, property = a.Property, usage = a.Usage.ToString(), action = a.RequiredAction }).ToList(),
        };
    }

    /// <summary>
    /// Maps an answer to a decision. Anything unexpected is <see cref="Indeterminate"/>: a missing or unknown
    /// <c>decision</c>, malformed constraints (a constraint is never dropped silently). A deny reports only attributes
    /// that were part of the request, so the PDP cannot inject others.
    /// </summary>
    /// <param name="policyVersion">The answer's <c>policyVersion</c>, if it has one.</param>
    public static AuthorizationDecision ParseDecision(JsonElement root, AuthorizationRequest request, out string? policyVersion)
    {
        ArgumentNullException.ThrowIfNull(request);
        policyVersion = null;
        if (root.ValueKind != JsonValueKind.Object || !root.TryGetProperty("decision", out var decision) || decision.ValueKind != JsonValueKind.String)
        {
            return new Indeterminate("pdp_invalid_response");
        }

        if (root.TryGetProperty("policyVersion", out var version) && version.ValueKind == JsonValueKind.String)
        {
            policyVersion = version.GetString();
        }

        var reason = root.TryGetProperty("reason", out var r) && r.ValueKind == JsonValueKind.String ? r.GetString()! : "pdp_denied";
        switch (decision.GetString())
        {
            case "permit":
                var constraints = new List<RowConstraint>();
                if (root.TryGetProperty("constraints", out var list) && !TryParseConstraints(list, constraints))
                {
                    return new Indeterminate("pdp_invalid_constraint");
                }

                return new Permit(constraints);
            case "deny":
                var denied = new HashSet<(string, string)>();
                if (root.TryGetProperty("deniedAttributes", out var attributes) && attributes.ValueKind == JsonValueKind.Array)
                {
                    foreach (var item in attributes.EnumerateArray())
                    {
                        if (item.ValueKind == JsonValueKind.Object
                            && item.TryGetProperty("entity", out var entity) && entity.ValueKind == JsonValueKind.String
                            && item.TryGetProperty("property", out var property) && property.ValueKind == JsonValueKind.String)
                        {
                            denied.Add((entity.GetString()!, property.GetString()!));
                        }
                    }
                }

                return new Deny(reason, request.Attributes.Where(a => denied.Contains((a.EntityType, a.Property))).ToList());
            default:
                return new Indeterminate("pdp_indeterminate");
        }
    }

    /// <summary>Parses <c>[ { "entity", "predicate" } ]</c>; <c>false</c> if any item is malformed.</summary>
    public static bool TryParseConstraints(JsonElement list, List<RowConstraint> constraints)
    {
        ArgumentNullException.ThrowIfNull(constraints);
        if (list.ValueKind != JsonValueKind.Array)
        {
            return false;
        }

        foreach (var item in list.EnumerateArray())
        {
            if (item.ValueKind != JsonValueKind.Object
                || !item.TryGetProperty("entity", out var entity) || entity.ValueKind != JsonValueKind.String
                || !item.TryGetProperty("predicate", out var predicate)
                || !TryParsePredicate(predicate, out var parsed))
            {
                return false;
            }

            constraints.Add(new RowConstraint(entity.GetString()!, parsed));
        }

        return true;
    }

    /// <summary>Parses a predicate; <c>false</c> for unknown shapes and nesting deeper than <see cref="MaxPredicateDepth"/>.</summary>
    public static bool TryParsePredicate(JsonElement element, out RowPredicate predicate) => ParsePredicate(element, 0, out predicate);

    /// <summary>Every property a predicate refers to, e.g. to validate it against the connectors' model.</summary>
    public static IEnumerable<string> Properties(RowPredicate predicate) => predicate switch
    {
        ComparisonPredicate comparison => [comparison.Property],
        AndPredicate and => and.Operands.SelectMany(Properties),
        OrPredicate or => or.Operands.SelectMany(Properties),
        NotPredicate not => Properties(not.Operand),
    };

    private static bool ParsePredicate(JsonElement element, int depth, out RowPredicate predicate)
    {
        predicate = default;
        if (depth > MaxPredicateDepth || element.ValueKind != JsonValueKind.Object)
        {
            return false;
        }

        if (element.TryGetProperty("and", out var and) || element.TryGetProperty("or", out and))
        {
            if (and.ValueKind != JsonValueKind.Array || and.GetArrayLength() == 0)
            {
                return false;
            }

            var operands = new List<RowPredicate>();
            foreach (var operand in and.EnumerateArray())
            {
                if (!ParsePredicate(operand, depth + 1, out var parsed))
                {
                    return false;
                }

                operands.Add(parsed);
            }

            predicate = element.TryGetProperty("and", out _) ? new AndPredicate(operands) : new OrPredicate(operands);
            return true;
        }

        if (element.TryGetProperty("not", out var not))
        {
            if (!ParsePredicate(not, depth + 1, out var inner))
            {
                return false;
            }

            predicate = new NotPredicate(inner);
            return true;
        }

        if (!element.TryGetProperty("property", out var property) || property.ValueKind != JsonValueKind.String)
        {
            return false;
        }

        if (element.TryGetProperty("eq", out var value) && IsScalar(value))
        {
            predicate = new ComparisonPredicate(property.GetString()!, ComparisonOperator.Eq, [value.Clone()]);
            return true;
        }

        if (element.TryGetProperty("ne", out value) && IsScalar(value))
        {
            predicate = new ComparisonPredicate(property.GetString()!, ComparisonOperator.Ne, [value.Clone()]);
            return true;
        }

        if (element.TryGetProperty("in", out value) && value.ValueKind == JsonValueKind.Array && value.EnumerateArray().All(IsScalar))
        {
            predicate = new ComparisonPredicate(property.GetString()!, ComparisonOperator.In, value.EnumerateArray().Select(v => (object)v.Clone()).ToList());
            return true;
        }

        return false;
    }

    private static bool IsScalar(JsonElement value) =>
        value.ValueKind is JsonValueKind.String or JsonValueKind.Number or JsonValueKind.True or JsonValueKind.False or JsonValueKind.Null;
}
