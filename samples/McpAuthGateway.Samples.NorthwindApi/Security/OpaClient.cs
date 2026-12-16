using System;
using System.Collections.Generic;
using System.Linq;
using System.Net.Http;
using System.Net.Http.Json;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;

namespace McpAuthGateway.Samples.NorthwindApi.Security;

/// <summary>The caller, taken only from the validated access token.</summary>
public sealed record Caller(string Issuer, string Subject, string Client, IReadOnlyList<string> Scopes, IReadOnlyList<string> Roles);

/// <param name="DenyReason"><c>null</c> for a permit.</param>
/// <param name="Constraints">Row predicates by entity set; only filled for a permit.</param>
public sealed record PdpDecision(string? DenyReason, ILookup<string, JsonElement> Constraints);

/// <summary>The PDP gave no usable decision. The service answers 503 and returns no data.</summary>
public sealed class PdpException(string message, Exception? inner = null) : Exception(message, inner);

/// <summary>
/// Asks the same OPA policy as the gateway (<c>mcpgw/decision</c>), in the wire format documented in
/// <c>docs/authorization.md</c>. A separate implementation: it shares the policy with the gateway, not the code.
/// </summary>
public sealed class OpaClient(HttpClient http)
{
    public async Task<PdpDecision> DecideAsync(Caller caller, string entitySet, IReadOnlyList<TouchedField> fields, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(caller);
        var request = new
        {
            input = new
            {
                subject = new { issuer = caller.Issuer, id = caller.Subject, tenant = (string?)null, client = caller.Client, scopes = caller.Scopes, roles = caller.Roles },
                action = AccessModel.ListAction(entitySet),
                resource = new { type = entitySet, id = (string?)null, tenant = (string?)null },
                attributes = fields.Select(f => new { entity = f.Entity, property = f.Property, usage = f.Usage, action = f.Action }),
            },
        };

        try
        {
            using var response = await http.PostAsJsonAsync("v1/data/mcpgw/decision", request, cancellationToken).ConfigureAwait(false);
            response.EnsureSuccessStatusCode();
            return Parse(await response.Content.ReadFromJsonAsync<JsonElement>(cancellationToken).ConfigureAwait(false));
        }
        catch (Exception ex) when (ex is HttpRequestException or JsonException || (ex is OperationCanceledException && !cancellationToken.IsCancellationRequested))
        {
            throw new PdpException("The PDP did not answer.", ex);
        }
    }

    private static PdpDecision Parse(JsonElement answer)
    {
        if (answer.ValueKind != JsonValueKind.Object || !answer.TryGetProperty("result", out var result) || result.ValueKind != JsonValueKind.Object)
        {
            throw new PdpException("The PDP has no decision rule 'mcpgw/decision'.");
        }

        switch (Text(result, "decision"))
        {
            case "deny":
                return new PdpDecision(Text(result, "reason") ?? "denied", Array.Empty<JsonElement>().ToLookup(_ => string.Empty));
            case "permit" when result.TryGetProperty("constraints", out var constraints) && constraints.ValueKind == JsonValueKind.Array:
                return new PdpDecision(null, constraints.EnumerateArray().Select(Constraint).ToLookup(c => c.Entity, c => c.Predicate, StringComparer.Ordinal));
            default:
                throw new PdpException("The PDP returned an unknown decision.");
        }
    }

    private static (string Entity, JsonElement Predicate) Constraint(JsonElement constraint) =>
        constraint.ValueKind == JsonValueKind.Object
        && Text(constraint, "entity") is { } entity && AccessModel.EntitySets.Contains(entity)
        && constraint.TryGetProperty("predicate", out var predicate)
            ? (entity, predicate)
            : throw new PdpException("The PDP returned a malformed row constraint.");

    private static string? Text(JsonElement element, string name) =>
        element.TryGetProperty(name, out var value) && value.ValueKind == JsonValueKind.String ? value.GetString() : null;
}
