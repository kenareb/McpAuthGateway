using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;

namespace McpAuthGateway.Core.Authorization;

/// <summary>Port to the external authorization system (policy decision point).</summary>
public interface IAuthorizationDecisionPoint
{
    ValueTask<AuthorizationDecision> CheckAsync(AuthorizationRequest request, CancellationToken ct);

    /// <summary>Returns exactly one decision per request, in the same order.</summary>
    ValueTask<IReadOnlyList<AuthorizationDecision>> CheckBatchAsync(IReadOnlyList<AuthorizationRequest> requests, CancellationToken ct);

    ValueTask<string?> GetPolicyVersionAsync(CancellationToken ct);
}
