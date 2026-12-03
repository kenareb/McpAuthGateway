using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Net.Http.Json;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using McpAuthGateway.Core.Authorization;

namespace McpAuthGateway.AuthAdapters.Template;

/// <summary>Settings of <see cref="HttpDecisionPoint"/>.</summary>
public sealed class HttpDecisionPointOptions
{
    /// <summary>Decision endpoint of the PDP, e.g. <c>https://pdp.example/v1/decisions</c>.</summary>
    public Uri? Endpoint { get; set; }

    /// <summary>
    /// Additional attempts after a transient failure (network error, 5xx, 429). A decision query has no side effects,
    /// so retrying is safe; keep the total below <c>Gateway:Authorization:TimeoutMs</c>, which bounds every call.
    /// </summary>
    public int Retries { get; set; } = 1;
}

/// <summary>
/// Commented template for a PDP reached over HTTP (plan section 11.2). It is deliberately product neutral: adapt the
/// request mapping and the response parsing to your authorization system (OpenFGA, OPA, Cedar, a custom service) and
/// keep the rules below.
/// <list type="bullet">
/// <item>Fail closed: every transport error, unexpected status or unreadable answer becomes <see cref="Indeterminate"/>;
/// the pipeline treats it like <see cref="Deny"/>. Never turn an error into <see cref="Permit"/>.</item>
/// <item>Data minimization: only subject attributes, action, resource and attribute names leave the gateway; no raw
/// tokens, no prompt text, no filter values.</item>
/// <item>Row constraints in the answer are mandatory. Unknown predicate shapes make the whole decision
/// <see cref="Indeterminate"/>, so a constraint is never silently dropped.</item>
/// <item>Timeouts, the circuit breaker and the decision cache are added by the host around every PDP
/// (<c>TimeoutDecisionPoint</c>, <c>CircuitBreakerDecisionPoint</c>, <c>CachingDecisionPoint</c>); the cache is keyed
/// by <see cref="GetPolicyVersionAsync"/>, so return a version that changes whenever the policy changes.</item>
/// </list>
/// </summary>
/// <remarks>
/// Wire format used by this template (JSON, camelCase):
/// <code>
/// POST {Endpoint}
/// { "subject": { "issuer", "id", "tenant", "client", "scopes": [], "roles": [] },
///   "action": "article:list",
///   "resource": { "type", "id", "tenant" } | null,
///   "attributes": [ { "entity", "property", "usage", "action" } ] }
///
/// 200 { "decision": "permit" | "deny" | "indeterminate", "reason": "...", "policyVersion": "...",
///       "deniedAttributes": [ { "entity", "property" } ],
///       "constraints": [ { "entity": "Products", "predicate": { "property": "Discontinued", "eq": false } } ] }
/// </code>
/// Predicates: <c>{ "property", "eq" | "ne" | "in" }</c>, <c>{ "and": [...] }</c>, <c>{ "or": [...] }</c>,
/// <c>{ "not": {...} }</c>, the same shape as the InMemory policy file.
/// </remarks>
public sealed class HttpDecisionPoint(HttpClient httpClient, HttpDecisionPointOptions options) : IAuthorizationDecisionPoint
{
    public const string ProviderName = "Http";

    private const int MaxPredicateDepth = 8;

    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web);

    private string? _policyVersion;

    public async ValueTask<AuthorizationDecision> CheckAsync(AuthorizationRequest request, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(request);
        var endpoint = options.Endpoint ?? throw new InvalidOperationException("HttpDecisionPointOptions.Endpoint is not configured.");

        for (var attempt = 0; ; attempt++)
        {
            try
            {
                using var response = await httpClient.PostAsJsonAsync(endpoint, ToWire(request), Json, ct).ConfigureAwait(false);
                if (IsTransient(response.StatusCode) && attempt < options.Retries)
                {
                    continue;
                }

                if (response.StatusCode != HttpStatusCode.OK)
                {
                    return new Indeterminate($"pdp_status_{(int)response.StatusCode}");
                }

                using var document = await JsonDocument.ParseAsync(await response.Content.ReadAsStreamAsync(ct).ConfigureAwait(false), cancellationToken: ct).ConfigureAwait(false);
                return Parse(document.RootElement, request);
            }
            catch (HttpRequestException) when (attempt < options.Retries)
            {
            }
            catch (HttpRequestException)
            {
                return new Indeterminate("pdp_unreachable");
            }
            catch (JsonException)
            {
                return new Indeterminate("pdp_invalid_response");
            }
        }
    }

    /// <summary>
    /// Sequential fallback. If your PDP offers a batch endpoint, call it here instead: <c>tools/list</c> asks for one
    /// decision per tool.
    /// </summary>
    public async ValueTask<IReadOnlyList<AuthorizationDecision>> CheckBatchAsync(IReadOnlyList<AuthorizationRequest> requests, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(requests);
        var decisions = new List<AuthorizationDecision>(requests.Count);
        foreach (var request in requests)
        {
            decisions.Add(await CheckAsync(request, ct).ConfigureAwait(false));
        }

        return decisions;
    }

    /// <summary>
    /// Last version reported by the PDP. If your PDP exposes the version separately (or an ETag), query it here so the
    /// cache can be invalidated before the next decision.
    /// </summary>
    public ValueTask<string?> GetPolicyVersionAsync(CancellationToken ct) => ValueTask.FromResult(Volatile.Read(ref _policyVersion));

    private static bool IsTransient(HttpStatusCode status) => status is HttpStatusCode.TooManyRequests || (int)status >= 500;

    private static object ToWire(AuthorizationRequest request) => new
    {
        subject = new
        {
            issuer = request.Subject.Issuer,
            id = request.Subject.SubjectId,
            tenant = request.Subject.TenantId,
            client = request.Subject.ClientId,
            scopes = request.Subject.Scopes.Order(StringComparer.Ordinal),
            roles = request.Subject.Roles.Order(StringComparer.Ordinal),
        },
        action = request.Action,
        resource = request.Resource is { } r ? new { type = r.Type, id = r.Id, tenant = r.TenantId } : null,
        attributes = request.Attributes.Select(a => new { entity = a.EntityType, property = a.Property, usage = a.Usage.ToString(), action = a.RequiredAction }),
    };

    private AuthorizationDecision Parse(JsonElement root, AuthorizationRequest request)
    {
        if (root.ValueKind != JsonValueKind.Object || !root.TryGetProperty("decision", out var decision) || decision.ValueKind != JsonValueKind.String)
        {
            return new Indeterminate("pdp_invalid_response");
        }

        if (root.TryGetProperty("policyVersion", out var version) && version.ValueKind == JsonValueKind.String)
        {
            Volatile.Write(ref _policyVersion, version.GetString());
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
                // Only attributes that were part of the request are reported back; the PDP cannot inject others.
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

    private static bool TryParseConstraints(JsonElement list, List<RowConstraint> constraints)
    {
        if (list.ValueKind != JsonValueKind.Array)
        {
            return false;
        }

        foreach (var item in list.EnumerateArray())
        {
            if (item.ValueKind != JsonValueKind.Object
                || !item.TryGetProperty("entity", out var entity) || entity.ValueKind != JsonValueKind.String
                || !item.TryGetProperty("predicate", out var predicate)
                || !TryParsePredicate(predicate, 0, out var parsed))
            {
                return false;
            }

            constraints.Add(new RowConstraint(entity.GetString()!, parsed));
        }

        return true;
    }

    private static bool TryParsePredicate(JsonElement element, int depth, out RowPredicate predicate)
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
                if (!TryParsePredicate(operand, depth + 1, out var parsed))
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
            if (!TryParsePredicate(not, depth + 1, out var inner))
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

        // Values stay JSON elements; the connector converts them to the property's type and fails closed on mismatch.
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
