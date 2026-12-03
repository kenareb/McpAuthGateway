using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using McpAuthGateway.Core.Authorization;

namespace McpAuthGateway.TestKit.Fakes;

/// <summary>Scriptable PDP for host tests. Registered under the provider name <see cref="ProviderName"/>.</summary>
public sealed class FakeDecisionPoint : IAuthorizationDecisionPoint
{
    public const string ProviderName = "Test";

    public Func<AuthorizationRequest, AuthorizationDecision> Decide { get; set; } = _ => Permit.Unconstrained;

    public Exception? Throw { get; set; }

    public ConcurrentQueue<AuthorizationRequest> Requests { get; } = new();

    public AuthorizationProviderRegistration Registration => new(ProviderName, _ => this);

    public ValueTask<AuthorizationDecision> CheckAsync(AuthorizationRequest request, CancellationToken ct)
    {
        Requests.Enqueue(request);
        return Throw is null ? ValueTask.FromResult(Decide(request)) : throw Throw;
    }

    public ValueTask<IReadOnlyList<AuthorizationDecision>> CheckBatchAsync(IReadOnlyList<AuthorizationRequest> requests, CancellationToken ct)
    {
        foreach (var request in requests)
        {
            Requests.Enqueue(request);
        }

        return Throw is null
            ? ValueTask.FromResult<IReadOnlyList<AuthorizationDecision>>(requests.Select(Decide).ToList())
            : throw Throw;
    }

    public ValueTask<string?> GetPolicyVersionAsync(CancellationToken ct) => ValueTask.FromResult<string?>("test");
}
