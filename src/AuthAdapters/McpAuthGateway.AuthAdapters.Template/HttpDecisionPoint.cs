using System;
using System.Collections.Generic;
using System.Net.Http;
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
/// request mapping and the response parsing to your authorization system and keep the rules below. The OPA and
/// OpenFGA adapters (<c>AuthAdapters.Opa</c>, <c>AuthAdapters.OpenFga</c>) are worked examples.
/// <list type="bullet">
/// <item>Fail closed: every transport error, unexpected status or unreadable answer becomes <see cref="Indeterminate"/>;
/// the pipeline treats it like <see cref="Deny"/>. Never turn an error into <see cref="Permit"/>
/// (<see cref="PdpHttpTransport"/>).</item>
/// <item>Data minimization: only subject attributes, action, resource and attribute names leave the gateway; no raw
/// tokens, no prompt text, no filter values (<see cref="PdpWireFormat.ToWire"/>).</item>
/// <item>Row constraints in the answer are mandatory. Unknown predicate shapes make the whole decision
/// <see cref="Indeterminate"/>, so a constraint is never silently dropped.</item>
/// <item>Timeouts, the circuit breaker and the decision cache are added by the host around every PDP
/// (<c>TimeoutDecisionPoint</c>, <c>CircuitBreakerDecisionPoint</c>, <c>CachingDecisionPoint</c>); the cache is keyed
/// by <see cref="GetPolicyVersionAsync"/>, so return a version that changes whenever the policy changes.</item>
/// </list>
/// </summary>
/// <remarks>The request and response format is described in <see cref="PdpWireFormat"/>.</remarks>
public sealed class HttpDecisionPoint(HttpClient httpClient, HttpDecisionPointOptions options) : IAuthorizationDecisionPoint
{
    public const string ProviderName = "Http";

    private string? _policyVersion;

    public async ValueTask<AuthorizationDecision> CheckAsync(AuthorizationRequest request, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(request);
        var endpoint = options.Endpoint ?? throw new InvalidOperationException("HttpDecisionPointOptions.Endpoint is not configured.");

        using var response = await PdpHttpTransport.SendAsync(httpClient, HttpMethod.Post, endpoint, PdpWireFormat.ToWire(request), options.Retries, ct).ConfigureAwait(false);
        if (response.Document is null)
        {
            return new Indeterminate(response.Error!);
        }

        var decision = PdpWireFormat.ParseDecision(response.Document.RootElement, request, out var version);
        if (version is not null)
        {
            Volatile.Write(ref _policyVersion, version);
        }

        return decision;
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
}
