using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using McpAuthGateway.Core.Diagnostics;

namespace McpAuthGateway.Core.Authorization;

/// <summary>
/// Short-lived decision cache. Stores only <see cref="Permit"/> and <see cref="Deny"/>, never <see cref="Indeterminate"/>.
/// The policy version is part of the key; if it cannot be determined, the cache is bypassed.
/// </summary>
public sealed class CachingDecisionPoint : IAuthorizationDecisionPoint
{
    private readonly IAuthorizationDecisionPoint _inner;
    private readonly TimeSpan _ttl;
    private readonly TimeProvider _time;
    private readonly int _maxEntries;
    private readonly ConcurrentDictionary<string, Entry> _entries = new(StringComparer.Ordinal);

    public CachingDecisionPoint(IAuthorizationDecisionPoint inner, TimeSpan ttl, TimeProvider time, int maxEntries = 10_000)
    {
        ArgumentOutOfRangeException.ThrowIfLessThanOrEqual(ttl, TimeSpan.Zero);
        ArgumentOutOfRangeException.ThrowIfLessThan(maxEntries, 1);
        _inner = inner;
        _ttl = ttl;
        _time = time;
        _maxEntries = maxEntries;
    }

    public async ValueTask<AuthorizationDecision> CheckAsync(AuthorizationRequest request, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(request);
        var (known, version) = await TryGetPolicyVersionAsync(ct).ConfigureAwait(false);
        if (!known)
        {
            return await _inner.CheckAsync(request, ct).ConfigureAwait(false);
        }

        var key = BuildKey(version, request);
        if (TryGetCached(key, out var cached))
        {
            return cached;
        }

        var decision = await _inner.CheckAsync(request, ct).ConfigureAwait(false);
        Store(key, decision);
        return decision;
    }

    public async ValueTask<IReadOnlyList<AuthorizationDecision>> CheckBatchAsync(IReadOnlyList<AuthorizationRequest> requests, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(requests);
        var (known, version) = await TryGetPolicyVersionAsync(ct).ConfigureAwait(false);
        if (!known)
        {
            return await _inner.CheckBatchAsync(requests, ct).ConfigureAwait(false);
        }

        var results = new AuthorizationDecision[requests.Count];
        var keys = new string[requests.Count];
        var misses = new List<int>();
        for (var i = 0; i < requests.Count; i++)
        {
            keys[i] = BuildKey(version, requests[i]);
            if (TryGetCached(keys[i], out var cached))
            {
                results[i] = cached;
            }
            else
            {
                misses.Add(i);
            }
        }

        if (misses.Count > 0)
        {
            var fresh = await _inner.CheckBatchAsync(misses.Select(i => requests[i]).ToList(), ct).ConfigureAwait(false);
            if (fresh.Count != misses.Count)
            {
                throw new InvalidOperationException($"PDP returned {fresh.Count} decisions instead of {misses.Count}.");
            }

            for (var j = 0; j < misses.Count; j++)
            {
                results[misses[j]] = fresh[j];
                Store(keys[misses[j]], fresh[j]);
            }
        }

        return results;
    }

    public ValueTask<string?> GetPolicyVersionAsync(CancellationToken ct) => _inner.GetPolicyVersionAsync(ct);

    private async ValueTask<(bool Known, string? Version)> TryGetPolicyVersionAsync(CancellationToken ct)
    {
        try
        {
            return (true, await _inner.GetPolicyVersionAsync(ct).ConfigureAwait(false));
        }
        catch (Exception ex) when (ex is not OperationCanceledException || !ct.IsCancellationRequested)
        {
            return (false, null);
        }
    }

    private bool TryGetCached(string key, out AuthorizationDecision decision)
    {
        if (_entries.TryGetValue(key, out var entry))
        {
            if (entry.ExpiresAt > _time.GetUtcNow())
            {
                GatewayTelemetry.DecisionCacheLookups.Add(1, new KeyValuePair<string, object?>("result", "hit"));
                decision = entry.Decision;
                return true;
            }

            _entries.TryRemove(key, out _);
        }

        GatewayTelemetry.DecisionCacheLookups.Add(1, new KeyValuePair<string, object?>("result", "miss"));
        decision = default;
        return false;
    }

    private void Store(string key, AuthorizationDecision decision)
    {
        if (decision is Indeterminate)
        {
            return;
        }

        var now = _time.GetUtcNow();
        if (_entries.Count >= _maxEntries)
        {
            foreach (var expired in _entries.Where(e => e.Value.ExpiresAt <= now).Select(e => e.Key).ToList())
            {
                _entries.TryRemove(expired, out _);
            }

            if (_entries.Count >= _maxEntries)
            {
                _entries.Clear();
            }
        }

        _entries[key] = new Entry(decision, now + _ttl);
    }

    private static string BuildKey(string? policyVersion, AuthorizationRequest request)
    {
        var sb = new StringBuilder();
        void Add(string? value)
        {
            var v = value ?? "\0";
            sb.Append(v.Length.ToString(CultureInfo.InvariantCulture)).Append(':').Append(v);
        }

        var s = request.Subject;
        Add(policyVersion);
        Add(s.Issuer);
        Add(s.SubjectId);
        Add(s.TenantId);
        Add(s.ClientId);
        Add(string.Join(' ', s.Roles.Order(StringComparer.Ordinal)));
        Add(string.Join(' ', s.Scopes.Order(StringComparer.Ordinal)));
        Add(request.Action);
        Add(request.Resource?.Type);
        Add(request.Resource?.Id);
        Add(request.Resource?.TenantId);
        Add(request.Attributes.Count.ToString(CultureInfo.InvariantCulture));
        foreach (var a in request.Attributes.OrderBy(a => a.EntityType, StringComparer.Ordinal).ThenBy(a => a.Property, StringComparer.Ordinal).ThenBy(a => a.Usage).ThenBy(a => a.RequiredAction, StringComparer.Ordinal))
        {
            Add(a.EntityType);
            Add(a.Property);
            Add(a.Usage.ToString());
            Add(a.RequiredAction);
        }

        foreach (var (k, v) in request.Context.OrderBy(c => c.Key, StringComparer.Ordinal))
        {
            Add(k);
            Add(v);
        }

        return sb.ToString();
    }

    private sealed record Entry(AuthorizationDecision Decision, DateTimeOffset ExpiresAt);
}
