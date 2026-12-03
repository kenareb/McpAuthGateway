using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using McpAuthGateway.Core.Authorization;
using McpAuthGateway.Host.Authentication;
using McpAuthGateway.Host.Configuration;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.Extensions.Diagnostics.HealthChecks;
using Microsoft.Extensions.Options;

namespace McpAuthGateway.Host.Observability;

/// <summary>Ready only if the PDP answers.</summary>
internal sealed class PdpReadinessCheck(IAuthorizationDecisionPoint pdp) : IHealthCheck
{
    public async Task<HealthCheckResult> CheckHealthAsync(HealthCheckContext context, CancellationToken cancellationToken = default)
    {
        try
        {
            var version = await pdp.GetPolicyVersionAsync(cancellationToken).ConfigureAwait(false);
            return HealthCheckResult.Healthy($"Policy version {version ?? "unknown"}.");
        }
#pragma warning disable CA1031 // Any PDP failure means "not ready".
        catch (Exception ex)
#pragma warning restore CA1031
        {
            return HealthCheckResult.Unhealthy("PDP not reachable.", ex);
        }
    }
}

/// <summary>Ready only if the OpenID metadata (incl. signing keys) of every identity provider can be loaded.</summary>
internal sealed class IdentityProviderReadinessCheck(IOptions<GatewayOptions> gateway, IOptionsMonitor<JwtBearerOptions> jwt) : IHealthCheck
{
    public async Task<HealthCheckResult> CheckHealthAsync(HealthCheckContext context, CancellationToken cancellationToken = default)
    {
        var failed = new List<string>();
        foreach (var provider in gateway.Value.Identity.Providers)
        {
            var options = jwt.Get(GatewayAuthentication.SchemeFor(provider.Name));
            if (options.Configuration is not null)
            {
                continue;
            }

            try
            {
                if (options.ConfigurationManager is null)
                {
                    failed.Add(provider.Name);
                    continue;
                }

                await options.ConfigurationManager.GetConfigurationAsync(cancellationToken).ConfigureAwait(false);
            }
#pragma warning disable CA1031 // Any metadata failure means "not ready".
            catch (Exception)
#pragma warning restore CA1031
            {
                failed.Add(provider.Name);
            }
        }

        return failed.Count == 0
            ? HealthCheckResult.Healthy()
            : HealthCheckResult.Unhealthy("Metadata unavailable for: " + string.Join(", ", failed));
    }
}
