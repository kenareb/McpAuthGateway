using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;

namespace McpAuthGateway.Core.Authorization;

/// <summary>Bounds every PDP call. A timeout surfaces as <see cref="TimeoutException"/>, which the pipeline treats as <see cref="Indeterminate"/>.</summary>
public sealed class TimeoutDecisionPoint(IAuthorizationDecisionPoint inner, TimeSpan timeout) : IAuthorizationDecisionPoint
{
    public ValueTask<AuthorizationDecision> CheckAsync(AuthorizationRequest request, CancellationToken ct) =>
        RunAsync(t => inner.CheckAsync(request, t), ct);

    public ValueTask<IReadOnlyList<AuthorizationDecision>> CheckBatchAsync(IReadOnlyList<AuthorizationRequest> requests, CancellationToken ct) =>
        RunAsync(t => inner.CheckBatchAsync(requests, t), ct);

    public ValueTask<string?> GetPolicyVersionAsync(CancellationToken ct) =>
        RunAsync(inner.GetPolicyVersionAsync, ct);

    private async ValueTask<T> RunAsync<T>(Func<CancellationToken, ValueTask<T>> call, CancellationToken ct)
    {
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        cts.CancelAfter(timeout);
        try
        {
            return await call(cts.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested)
        {
            throw new TimeoutException($"PDP did not answer within {timeout.TotalMilliseconds} ms.");
        }
    }
}
