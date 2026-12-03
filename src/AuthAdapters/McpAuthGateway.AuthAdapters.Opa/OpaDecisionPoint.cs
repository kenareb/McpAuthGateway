using System;
using System.Collections.Generic;
using System.Linq;
using System.Net.Http;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using McpAuthGateway.AuthAdapters.Template;
using McpAuthGateway.Core.Authorization;

namespace McpAuthGateway.AuthAdapters.Opa;

/// <summary>Settings of <see cref="OpaDecisionPoint"/> (<c>Gateway:Authorization:Opa</c>).</summary>
public sealed class OpaDecisionPointOptions
{
    /// <summary>Base address of the OPA server, e.g. <c>http://localhost:8181/</c>.</summary>
    public Uri? BaseUrl { get; set; }

    /// <summary>Rule answering a single request in the gateway's wire format (<see cref="PdpWireFormat"/>).</summary>
    public string DecisionPath { get; set; } = "mcpgw/decision";

    /// <summary>
    /// Rule answering <c>{"requests": [...]}</c> with an array of decisions, one per request and in order. Empty: batches
    /// are sent as single requests one after the other.
    /// </summary>
    public string BatchPath { get; set; } = "mcpgw/decisions";

    /// <summary>Rule holding the policy version (a string). Empty: the version reported in the last decision is used.</summary>
    public string PolicyVersionPath { get; set; } = "mcpgw/policy_version";

    /// <summary>How long a queried policy version is reused before OPA is asked again.</summary>
    public int PolicyVersionRefreshSeconds { get; set; } = 5;

    /// <summary>Additional attempts after a transient failure (network error, 5xx, 429).</summary>
    public int Retries { get; set; } = 1;

    /// <summary>Bearer token for OPA's <c>--authentication=token</c>; set it from user secrets or the environment.</summary>
    public string? ApiToken { get; set; }
}

/// <summary>
/// PDP adapter for Open Policy Agent (Data API, <c>POST /v1/data/{path}</c>). The gateway's neutral request
/// (<see cref="PdpWireFormat"/>) becomes OPA's <c>input</c>; the Rego policy answers in the same wire format, so all
/// semantics (roles, attribute rights, row constraints) live in Rego. The demo policy is
/// <c>src/McpAuthGateway.Host/policies/opa/mcpgw.rego</c>.
/// <list type="bullet">
/// <item>Fail closed: transport errors, non-200 answers, an undefined result (wrong path, policy not loaded) and every
/// malformed answer become <see cref="Indeterminate"/>; a batch answer of the wrong length makes every decision of the
/// batch <see cref="Indeterminate"/>.</item>
/// <item>Batches (one request per tool in <c>tools/list</c>) are a single call to <see cref="OpaDecisionPointOptions.BatchPath"/>.</item>
/// <item>The policy version comes from a Rego rule and is refreshed every few seconds, so a changed policy invalidates
/// the gateway's decision cache without a restart.</item>
/// </list>
/// </summary>
public sealed class OpaDecisionPoint : IAuthorizationDecisionPoint
{
    public const string ProviderName = "Opa";

    private readonly HttpClient _http;
    private readonly OpaDecisionPointOptions _options;
    private readonly TimeProvider _time;
    private readonly Uri _decision;
    private readonly Uri? _batch;
    private readonly Uri? _version;
    private VersionEntry? _cachedVersion;

    public OpaDecisionPoint(HttpClient http, OpaDecisionPointOptions options, TimeProvider? time = null)
    {
        ArgumentNullException.ThrowIfNull(http);
        ArgumentNullException.ThrowIfNull(options);
        var baseUrl = options.BaseUrl ?? throw new InvalidOperationException("Gateway:Authorization:Opa:BaseUrl is not configured.");
        ArgumentException.ThrowIfNullOrWhiteSpace(options.DecisionPath);
        baseUrl = baseUrl.AbsoluteUri.EndsWith('/') ? baseUrl : new Uri(baseUrl.AbsoluteUri + "/");
        _http = http;
        _options = options;
        _time = time ?? TimeProvider.System;
        _decision = DataUri(baseUrl, options.DecisionPath);
        _batch = string.IsNullOrWhiteSpace(options.BatchPath) ? null : DataUri(baseUrl, options.BatchPath);
        _version = string.IsNullOrWhiteSpace(options.PolicyVersionPath) ? null : DataUri(baseUrl, options.PolicyVersionPath);
    }

    public async ValueTask<AuthorizationDecision> CheckAsync(AuthorizationRequest request, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(request);
        using var response = await PostAsync(_decision, PdpWireFormat.ToWire(request), ct).ConfigureAwait(false);
        if (Result(response, out var error) is not { } result)
        {
            return new Indeterminate(error);
        }

        return Decide(result, request);
    }

    public async ValueTask<IReadOnlyList<AuthorizationDecision>> CheckBatchAsync(IReadOnlyList<AuthorizationRequest> requests, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(requests);
        if (requests.Count == 0)
        {
            return [];
        }

        if (_batch is null)
        {
            var decisions = new List<AuthorizationDecision>(requests.Count);
            foreach (var request in requests)
            {
                decisions.Add(await CheckAsync(request, ct).ConfigureAwait(false));
            }

            return decisions;
        }

        using var response = await PostAsync(_batch, new { requests = requests.Select(PdpWireFormat.ToWire).ToList() }, ct).ConfigureAwait(false);
        if (Result(response, out var error) is not { } result)
        {
            return All(requests, error);
        }

        if (result.ValueKind != JsonValueKind.Array || result.GetArrayLength() != requests.Count)
        {
            return All(requests, "pdp_invalid_batch");
        }

        return result.EnumerateArray().Select((item, i) => Decide(item, requests[i])).ToList();
    }

    /// <summary>
    /// The value of <see cref="OpaDecisionPointOptions.PolicyVersionPath"/>, reused for
    /// <see cref="OpaDecisionPointOptions.PolicyVersionRefreshSeconds"/>. Throws if OPA cannot answer, which bypasses the
    /// decision cache and marks the gateway as not ready.
    /// </summary>
    public async ValueTask<string?> GetPolicyVersionAsync(CancellationToken ct)
    {
        if (_version is null)
        {
            return Volatile.Read(ref _cachedVersion)?.Version;
        }

        var now = _time.GetUtcNow();
        if (Volatile.Read(ref _cachedVersion) is { } cached && cached.ExpiresAt > now)
        {
            return cached.Version;
        }

        using var response = await PdpHttpTransport.SendAsync(_http, HttpMethod.Get, _version, null, _options.Retries, ct).ConfigureAwait(false);
        if (Result(response, out var error) is not { ValueKind: JsonValueKind.String } result)
        {
            throw new InvalidOperationException($"OPA policy version is not available ({error}).");
        }

        var version = result.GetString();
        Volatile.Write(ref _cachedVersion, new VersionEntry(version, now + TimeSpan.FromSeconds(Math.Max(0, _options.PolicyVersionRefreshSeconds))));
        return version;
    }

    private ValueTask<PdpResponse> PostAsync(Uri endpoint, object input, CancellationToken ct) =>
        PdpHttpTransport.SendAsync(_http, HttpMethod.Post, endpoint, new { input }, _options.Retries, ct);

    private AuthorizationDecision Decide(JsonElement result, AuthorizationRequest request)
    {
        var decision = PdpWireFormat.ParseDecision(result, request, out var version);
        if (_version is null && version is not null)
        {
            Volatile.Write(ref _cachedVersion, new VersionEntry(version, DateTimeOffset.MaxValue));
        }

        return decision;
    }

    /// <summary>OPA answers <c>{"result": ...}</c>; a missing <c>result</c> means the rule is undefined.</summary>
    private static JsonElement? Result(PdpResponse response, out string error)
    {
        if (response.Document is null)
        {
            error = response.Error!;
            return null;
        }

        var root = response.Document.RootElement;
        if (root.ValueKind == JsonValueKind.Object && root.TryGetProperty("result", out var result))
        {
            error = string.Empty;
            return result;
        }

        error = "pdp_undefined";
        return null;
    }

    private static List<AuthorizationDecision> All(IReadOnlyList<AuthorizationRequest> requests, string error) =>
        requests.Select(_ => (AuthorizationDecision)new Indeterminate(error)).ToList();

    private static Uri DataUri(Uri baseUrl, string path)
    {
        var trimmed = path.Trim('/');
        if (trimmed.Split('/').Any(segment => segment.Length == 0 || segment is "." or ".." || segment.Any(c => !(char.IsAsciiLetterOrDigit(c) || c is '_' or '-'))))
        {
            throw new InvalidOperationException($"OPA rule path '{path}' must consist of letters, digits, '_' and '-' separated by '/'.");
        }

        return new Uri(baseUrl, "v1/data/" + trimmed);
    }

    private sealed record VersionEntry(string? Version, DateTimeOffset ExpiresAt);
}
