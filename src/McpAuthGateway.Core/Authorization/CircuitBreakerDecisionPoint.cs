using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;

namespace McpAuthGateway.Core.Authorization;

/// <summary>Thrown while the PDP circuit is open; the pipeline treats it like any PDP failure (fail closed).</summary>
public sealed class PdpUnavailableException : Exception
{
    public PdpUnavailableException()
        : base("The PDP circuit is open.")
    {
    }

    public PdpUnavailableException(string message)
        : base(message)
    {
    }

    public PdpUnavailableException(string message, Exception innerException)
        : base(message, innerException)
    {
    }
}

/// <summary>
/// Circuit breaker around the PDP: after <c>failureThreshold</c> consecutive failures (exceptions and timeouts) calls
/// fail immediately for <c>breakDuration</c>, so a failing PDP is not hammered and callers get a fast, closed answer.
/// After the break one trial call is let through; success closes the circuit, failure opens it again.
/// </summary>
public sealed class CircuitBreakerDecisionPoint : IAuthorizationDecisionPoint
{
    private readonly IAuthorizationDecisionPoint _inner;
    private readonly int _failureThreshold;
    private readonly TimeSpan _breakDuration;
    private readonly TimeProvider _time;
    private readonly Lock _gate = new();
    private int _failures;
    private DateTimeOffset _openUntil = DateTimeOffset.MinValue;
    private bool _trialInFlight;

    public CircuitBreakerDecisionPoint(IAuthorizationDecisionPoint inner, int failureThreshold, TimeSpan breakDuration, TimeProvider time)
    {
        ArgumentNullException.ThrowIfNull(inner);
        ArgumentOutOfRangeException.ThrowIfLessThan(failureThreshold, 1);
        ArgumentOutOfRangeException.ThrowIfLessThanOrEqual(breakDuration, TimeSpan.Zero);
        ArgumentNullException.ThrowIfNull(time);
        _inner = inner;
        _failureThreshold = failureThreshold;
        _breakDuration = breakDuration;
        _time = time;
    }

    public bool IsOpen
    {
        get
        {
            lock (_gate)
            {
                return _failures >= _failureThreshold && _time.GetUtcNow() < _openUntil;
            }
        }
    }

    public ValueTask<AuthorizationDecision> CheckAsync(AuthorizationRequest request, CancellationToken ct) =>
        RunAsync(t => _inner.CheckAsync(request, t), ct);

    public ValueTask<IReadOnlyList<AuthorizationDecision>> CheckBatchAsync(IReadOnlyList<AuthorizationRequest> requests, CancellationToken ct) =>
        RunAsync(t => _inner.CheckBatchAsync(requests, t), ct);

    /// <summary>
    /// Fails fast while the circuit is open, but neither counts as failure nor as success: the pipeline asks for the
    /// version after every decision (audit), and a cheap version lookup must not hide failing checks.
    /// </summary>
    public ValueTask<string?> GetPolicyVersionAsync(CancellationToken ct)
    {
        lock (_gate)
        {
            if (_failures >= _failureThreshold && _time.GetUtcNow() < _openUntil)
            {
                throw new PdpUnavailableException();
            }
        }

        return _inner.GetPolicyVersionAsync(ct);
    }

    private async ValueTask<T> RunAsync<T>(Func<CancellationToken, ValueTask<T>> call, CancellationToken ct)
    {
        var trial = Enter();
        try
        {
            var result = await call(ct).ConfigureAwait(false);
            Succeeded();
            return result;
        }
        catch (Exception ex) when (ex is not OperationCanceledException || !ct.IsCancellationRequested)
        {
            Failed(trial);
            throw;
        }
        finally
        {
            if (trial)
            {
                lock (_gate)
                {
                    _trialInFlight = false;
                }
            }
        }
    }

    /// <returns><c>true</c> if this call is the trial after a break.</returns>
    private bool Enter()
    {
        lock (_gate)
        {
            if (_failures < _failureThreshold)
            {
                return false;
            }

            if (_time.GetUtcNow() < _openUntil || _trialInFlight)
            {
                throw new PdpUnavailableException();
            }

            _trialInFlight = true;
            return true;
        }
    }

    private void Succeeded()
    {
        lock (_gate)
        {
            _failures = 0;
        }
    }

    private void Failed(bool trial)
    {
        lock (_gate)
        {
            _failures = trial ? _failureThreshold : _failures + 1;
            if (_failures >= _failureThreshold)
            {
                _openUntil = _time.GetUtcNow() + _breakDuration;
            }
        }
    }
}
