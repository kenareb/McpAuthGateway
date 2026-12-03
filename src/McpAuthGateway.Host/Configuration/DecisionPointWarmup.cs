using System.Threading;
using System.Threading.Tasks;
using McpAuthGateway.Core.Authorization;
using Microsoft.Extensions.Hosting;

namespace McpAuthGateway.Host.Configuration;

/// <summary>Creates the PDP at startup, so an invalid policy or PDP configuration stops the host instead of the first call.</summary>
internal sealed class DecisionPointWarmup(IAuthorizationDecisionPoint pdp) : IHostedService
{
    public Task StartAsync(CancellationToken cancellationToken)
    {
        _ = pdp;
        return Task.CompletedTask;
    }

    public Task StopAsync(CancellationToken cancellationToken) => Task.CompletedTask;
}
