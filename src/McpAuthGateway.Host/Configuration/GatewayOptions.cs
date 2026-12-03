using System;
using System.Collections.Generic;
using System.Linq;
using McpAuthGateway.AuthAdapters.InMemory;
using McpAuthGateway.AuthAdapters.Opa;
using McpAuthGateway.AuthAdapters.OpenFga;
using McpAuthGateway.Core.Authorization;
using McpAuthGateway.Core.Identity;
using Microsoft.Extensions.Options;

namespace McpAuthGateway.Host.Configuration;

public sealed class GatewayOptions
{
    public const string Section = "Gateway";

    /// <summary>Canonical URI of the gateway; the audience/resource value in every IdP.</summary>
    public string CanonicalUri { get; set; } = string.Empty;

    /// <summary>Whether denied attribute names are returned to the client so the model can correct itself.</summary>
    public bool ExposeDeniedAttributes { get; set; }

    public IdentitySettings Identity { get; set; } = new();

    public AuthorizationSettings Authorization { get; set; } = new();

    public RateLimitSettings RateLimit { get; set; } = new();
}

public sealed class IdentitySettings
{
    public List<IdentityProviderOptions> Providers { get; set; } = [];
}

public sealed class AuthorizationSettings
{
    public string Provider { get; set; } = "InMemory";

    public int TimeoutMs { get; set; } = 800;

    /// <summary>0 disables the decision cache.</summary>
    public int DecisionCacheSeconds { get; set; } = 15;

    /// <summary>Consecutive PDP failures that open the circuit; 0 disables the circuit breaker.</summary>
    public int CircuitBreakerFailures { get; set; } = 5;

    public int CircuitBreakerSeconds { get; set; } = 30;

    /// <summary>Settings of the InMemory reference PDP; used when <see cref="Provider"/> is <c>InMemory</c>.</summary>
    public InMemoryPdpSettings InMemory { get; set; } = new();

    /// <summary>Settings of the Open Policy Agent adapter; used when <see cref="Provider"/> is <c>Opa</c>.</summary>
    public OpaDecisionPointOptions Opa { get; set; } = new();

    /// <summary>Settings of the OpenFGA adapter; used when <see cref="Provider"/> is <c>OpenFga</c>.</summary>
    public OpenFgaDecisionPointOptions OpenFga { get; set; } = new();
}

public sealed class InMemoryPdpSettings
{
    /// <summary>Policy file; relative paths resolve against the content root, then the application directory.</summary>
    public string PolicyFile { get; set; } = "policies/demo-policy.json";

    /// <summary>Fault injection for fail-closed tests and demos. Never set this in production.</summary>
    public InMemoryFault Fault { get; set; } = InMemoryFault.None;

    public int FaultDelayMs { get; set; }
}

public sealed class RateLimitSettings
{
    /// <summary>Requests per subject and client per window; 0 disables rate limiting.</summary>
    public int PermitLimit { get; set; } = 60;

    public int WindowSeconds { get; set; } = 60;
}

internal sealed class GatewayOptionsValidator(
    IEnumerable<AuthorizationProviderRegistration> authorizationProviders,
    IEnumerable<IdentityProfileRegistration> identityProfiles) : IValidateOptions<GatewayOptions>
{
    public ValidateOptionsResult Validate(string? name, GatewayOptions options)
    {
        var errors = new List<string>();

        if (!Uri.TryCreate(options.CanonicalUri, UriKind.Absolute, out _))
        {
            errors.Add("Gateway:CanonicalUri must be an absolute URI.");
        }

        if (options.Identity.Providers.Count == 0)
        {
            errors.Add("Gateway:Identity:Providers must contain at least one identity provider.");
        }

        foreach (var duplicate in options.Identity.Providers.GroupBy(p => p.Name, StringComparer.OrdinalIgnoreCase).Where(g => g.Count() > 1))
        {
            errors.Add($"Identity provider name '{duplicate.Key}' is used more than once.");
        }

        foreach (var duplicate in options.Identity.Providers.GroupBy(p => p.Issuer, StringComparer.Ordinal).Where(g => g.Count() > 1))
        {
            errors.Add($"Issuer '{duplicate.Key}' is configured more than once.");
        }

        var types = identityProfiles.Select(r => r.Type).ToHashSet(StringComparer.OrdinalIgnoreCase);
        foreach (var provider in options.Identity.Providers)
        {
            if (string.IsNullOrWhiteSpace(provider.Name))
            {
                errors.Add("Every identity provider needs a Name.");
            }

            if (!Uri.TryCreate(provider.Issuer, UriKind.Absolute, out _))
            {
                errors.Add($"Identity provider '{provider.Name}': Issuer must be an absolute URI.");
            }

            if (!types.Contains(provider.Type))
            {
                errors.Add($"Identity provider '{provider.Name}': unknown Type '{provider.Type}'. Known: {string.Join(", ", types)}.");
            }
        }

        if (!authorizationProviders.Any(r => string.Equals(r.Name, options.Authorization.Provider, StringComparison.OrdinalIgnoreCase)))
        {
            errors.Add($"Gateway:Authorization:Provider '{options.Authorization.Provider}' is not registered.");
        }

        ValidateAdapter(options.Authorization, errors);

        if (options.Authorization.TimeoutMs <= 0)
        {
            errors.Add("Gateway:Authorization:TimeoutMs must be positive.");
        }

        if (options.Authorization.CircuitBreakerFailures < 0 || options.Authorization.CircuitBreakerSeconds <= 0)
        {
            errors.Add("Gateway:Authorization:CircuitBreakerFailures must not be negative and CircuitBreakerSeconds must be positive.");
        }

        if (options.Authorization.DecisionCacheSeconds < 0)
        {
            errors.Add("Gateway:Authorization:DecisionCacheSeconds must not be negative.");
        }

        return errors.Count == 0 ? ValidateOptionsResult.Success : ValidateOptionsResult.Fail(errors);
    }

    /// <summary>Settings of the selected external PDP; the others are ignored.</summary>
    private static void ValidateAdapter(AuthorizationSettings settings, List<string> errors)
    {
        static bool IsHttpUri(Uri? uri) => uri is { IsAbsoluteUri: true } && (uri.Scheme == Uri.UriSchemeHttp || uri.Scheme == Uri.UriSchemeHttps);

        if (string.Equals(settings.Provider, OpaDecisionPoint.ProviderName, StringComparison.OrdinalIgnoreCase))
        {
            if (!IsHttpUri(settings.Opa.BaseUrl))
            {
                errors.Add("Gateway:Authorization:Opa:BaseUrl must be an absolute http(s) URI.");
            }

            if (string.IsNullOrWhiteSpace(settings.Opa.DecisionPath))
            {
                errors.Add("Gateway:Authorization:Opa:DecisionPath is required.");
            }

            if (settings.Opa.Retries is < 0 or > 3)
            {
                errors.Add("Gateway:Authorization:Opa:Retries must be between 0 and 3.");
            }
        }

        if (string.Equals(settings.Provider, OpenFgaDecisionPoint.ProviderName, StringComparison.OrdinalIgnoreCase))
        {
            var fga = settings.OpenFga;
            if (!IsHttpUri(fga.ApiUrl))
            {
                errors.Add("Gateway:Authorization:OpenFga:ApiUrl must be an absolute http(s) URI.");
            }

            if (string.IsNullOrWhiteSpace(fga.StoreId) && string.IsNullOrWhiteSpace(fga.StoreName))
            {
                errors.Add("Gateway:Authorization:OpenFga needs a StoreId or a StoreName.");
            }

            if (fga.MaxChecksPerBatch < 1)
            {
                errors.Add("Gateway:Authorization:OpenFga:MaxChecksPerBatch must be positive.");
            }

            if (fga.Retries is < 0 or > 3)
            {
                errors.Add("Gateway:Authorization:OpenFga:Retries must be between 0 and 3.");
            }

            if (!string.IsNullOrWhiteSpace(fga.Consistency) && fga.Consistency is not ("MINIMIZE_LATENCY" or "HIGHER_CONSISTENCY"))
            {
                errors.Add("Gateway:Authorization:OpenFga:Consistency must be MINIMIZE_LATENCY or HIGHER_CONSISTENCY.");
            }
        }
    }
}
