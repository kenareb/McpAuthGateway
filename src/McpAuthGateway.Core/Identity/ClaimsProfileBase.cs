using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Claims;
using System.Text.Json;

namespace McpAuthGateway.Core.Identity;

/// <summary>
/// Common claim mapping shared by the provider profiles: exact issuer match, <c>sub</c>, <c>azp</c>/<c>client_id</c>,
/// <c>scope</c> and an optional tenant claim. Derived profiles only decide where roles come from.
/// </summary>
/// <remarks>Expects claims as produced by <c>JsonWebTokenHandler</c> without inbound claim mapping.</remarks>
public abstract class ClaimsProfileBase : IIdentityProviderProfile
{
    private const string JsonValueType = "JSON";
    private const string JsonArrayValueType = "JSON_ARRAY";

    protected ClaimsProfileBase(string name, IdentityProviderOptions options, string audience)
    {
        ArgumentNullException.ThrowIfNull(options);
        ArgumentException.ThrowIfNullOrWhiteSpace(options.Issuer);
        ArgumentException.ThrowIfNullOrWhiteSpace(audience);
        Name = name;
        Options = options;
        Validation = new IdpValidationHints(options.Issuer, [audience]);
    }

    public string Name { get; }

    public IdpValidationHints Validation { get; }

    protected IdentityProviderOptions Options { get; }

    /// <summary>Exact, case-sensitive comparison; no normalisation of trailing slashes (mix-up protection).</summary>
    public bool Matches(string issuer) => string.Equals(Options.Issuer, issuer, StringComparison.Ordinal);

    public Subject MapToSubject(ClaimsPrincipal principal)
    {
        ArgumentNullException.ThrowIfNull(principal);
        var issuer = Required(principal, "iss");
        if (!Matches(issuer))
        {
            throw new SubjectMappingException($"Issuer '{issuer}' does not belong to profile '{Options.Name}'.");
        }

        var clientId = Optional(principal, "azp") ?? Optional(principal, "client_id")
            ?? throw new SubjectMappingException("Neither 'azp' nor 'client_id' is present.");

        return new Subject(
            issuer,
            Required(principal, "sub"),
            Options.TenantClaim is { Length: > 0 } tenantClaim ? Optional(principal, tenantClaim) : null,
            clientId,
            ReadScopes(principal),
            ReadRoles(principal).Where(r => r.Length > 0).ToHashSet(StringComparer.Ordinal));
    }

    /// <inheritdoc/>
    public virtual bool IsAccessToken(ClaimsPrincipal principal) => true;

    /// <summary>Role names in the IdP-specific token shape.</summary>
    protected abstract IEnumerable<string> ReadRoles(ClaimsPrincipal principal);

    protected static string Required(ClaimsPrincipal principal, string type) =>
        Optional(principal, type) ?? throw new SubjectMappingException($"Claim '{type}' is missing.");

    protected static string? Optional(ClaimsPrincipal principal, string type)
    {
        ArgumentNullException.ThrowIfNull(principal);
        var value = principal.FindFirst(type)?.Value;
        return string.IsNullOrWhiteSpace(value) ? null : value;
    }

    /// <summary>String values of a claim that may appear several times or as a JSON array.</summary>
    protected static IEnumerable<string> Values(ClaimsPrincipal principal, string type)
    {
        ArgumentNullException.ThrowIfNull(principal);
        foreach (var claim in principal.FindAll(type))
        {
            if (claim.ValueType is JsonArrayValueType or JsonValueType && claim.Value.TrimStart().StartsWith('['))
            {
                foreach (var value in StringsOf(Parse(claim.Value, type)))
                {
                    yield return value;
                }
            }
            else
            {
                yield return claim.Value;
            }
        }
    }

    /// <summary>String array found at <paramref name="path"/> inside a JSON object claim, e.g. <c>realm_access</c> → <c>roles</c>.</summary>
    protected static IEnumerable<string> ValuesAt(ClaimsPrincipal principal, string type, params string[] path)
    {
        ArgumentNullException.ThrowIfNull(principal);
        ArgumentNullException.ThrowIfNull(path);
        foreach (var claim in principal.FindAll(type))
        {
            var element = Parse(claim.Value, type);
            foreach (var segment in path)
            {
                if (element.ValueKind != JsonValueKind.Object || !element.TryGetProperty(segment, out element))
                {
                    element = default;
                    break;
                }
            }

            foreach (var value in StringsOf(element))
            {
                yield return value;
            }
        }
    }

    private static HashSet<string> ReadScopes(ClaimsPrincipal principal) =>
        principal.FindAll("scope").Concat(principal.FindAll("scp"))
            .SelectMany(c => c.Value.Split(' ', StringSplitOptions.RemoveEmptyEntries))
            .ToHashSet(StringComparer.Ordinal);

    private static JsonElement Parse(string json, string type)
    {
        try
        {
            using var document = JsonDocument.Parse(json);
            return document.RootElement.Clone();
        }
        catch (JsonException ex)
        {
            throw new SubjectMappingException($"Claim '{type}' is not valid JSON.", ex);
        }
    }

    private static IEnumerable<string> StringsOf(JsonElement element) =>
        element.ValueKind == JsonValueKind.Array
            ? element.EnumerateArray().Where(e => e.ValueKind == JsonValueKind.String).Select(e => e.GetString()!)
            : [];
}
