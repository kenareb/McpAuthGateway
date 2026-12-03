using System;
using System.Threading;
using System.Threading.Tasks;
using McpAuthGateway.Core.Authorization;
using Microsoft.Extensions.Time.Testing;
using Shouldly;
using Xunit;

namespace McpAuthGateway.Core.Tests;

public sealed class CircuitBreakerDecisionPointTests
{
    private static readonly TimeSpan Break = TimeSpan.FromSeconds(30);

    private readonly FakeTimeProvider _time = new();
    private readonly ScriptedDecisionPoint _inner = new(new StepLog(), _ => Permit.Unconstrained);
    private readonly CircuitBreakerDecisionPoint _breaker;

    public CircuitBreakerDecisionPointTests()
    {
        _breaker = new CircuitBreakerDecisionPoint(_inner, 3, Break, _time);
    }

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private static AuthorizationRequest Request => AuthorizationRequest.Coarse(TestData.Alice, "article:list", "Products");

    [Fact]
    public async Task Opens_after_consecutive_failures_and_fails_fast()
    {
        _inner.ThrowOnCheck = new TimeoutException();
        for (var i = 0; i < 3; i++)
        {
            await Should.ThrowAsync<TimeoutException>(async () => await _breaker.CheckAsync(Request, Ct));
        }

        _breaker.IsOpen.ShouldBeTrue();
        await Should.ThrowAsync<PdpUnavailableException>(async () => await _breaker.CheckAsync(Request, Ct));
        await Should.ThrowAsync<PdpUnavailableException>(async () => await _breaker.CheckBatchAsync([Request], Ct));
        await Should.ThrowAsync<PdpUnavailableException>(async () => await _breaker.GetPolicyVersionAsync(Ct));
        _inner.CheckCalls.ShouldBe(3);
    }

    [Fact]
    public async Task Success_resets_the_failure_count()
    {
        _inner.ThrowOnCheck = new InvalidOperationException();
        await Should.ThrowAsync<InvalidOperationException>(async () => await _breaker.CheckAsync(Request, Ct));
        await Should.ThrowAsync<InvalidOperationException>(async () => await _breaker.CheckAsync(Request, Ct));
        _inner.ThrowOnCheck = null;
        (await _breaker.CheckAsync(Request, Ct) is Permit).ShouldBeTrue();
        _inner.ThrowOnCheck = new InvalidOperationException();
        await Should.ThrowAsync<InvalidOperationException>(async () => await _breaker.CheckAsync(Request, Ct));

        _breaker.IsOpen.ShouldBeFalse();
    }

    [Fact]
    public async Task Successful_trial_after_the_break_closes_the_circuit()
    {
        await OpenAsync();
        _time.Advance(Break);
        _inner.ThrowOnCheck = null;

        (await _breaker.CheckAsync(Request, Ct) is Permit).ShouldBeTrue();
        (await _breaker.CheckAsync(Request, Ct) is Permit).ShouldBeTrue();
        _breaker.IsOpen.ShouldBeFalse();
    }

    [Fact]
    public async Task Failed_trial_opens_the_circuit_again()
    {
        await OpenAsync();
        _time.Advance(Break);

        await Should.ThrowAsync<InvalidOperationException>(async () => await _breaker.CheckAsync(Request, Ct));

        _breaker.IsOpen.ShouldBeTrue();
        await Should.ThrowAsync<PdpUnavailableException>(async () => await _breaker.CheckAsync(Request, Ct));
    }

    [Fact]
    public async Task Policy_version_lookups_do_not_reset_the_failure_count()
    {
        _inner.ThrowOnCheck = new InvalidOperationException();
        for (var i = 0; i < 2; i++)
        {
            await Should.ThrowAsync<InvalidOperationException>(async () => await _breaker.CheckAsync(Request, Ct));
            (await _breaker.GetPolicyVersionAsync(Ct)).ShouldBe("v1");
        }

        await Should.ThrowAsync<InvalidOperationException>(async () => await _breaker.CheckAsync(Request, Ct));

        _breaker.IsOpen.ShouldBeTrue();
        await Should.ThrowAsync<PdpUnavailableException>(async () => await _breaker.GetPolicyVersionAsync(Ct));
    }

    [Fact]
    public async Task Caller_cancellation_is_not_a_failure()
    {
        using var cts = new CancellationTokenSource();
        await cts.CancelAsync();
        _inner.ThrowOnCheck = new OperationCanceledException(cts.Token);
        for (var i = 0; i < 5; i++)
        {
            await Should.ThrowAsync<OperationCanceledException>(async () => await _breaker.CheckAsync(Request, cts.Token));
        }

        _breaker.IsOpen.ShouldBeFalse();
    }

    [Fact]
    public async Task Deny_and_indeterminate_answers_are_not_failures()
    {
        var breaker = new CircuitBreakerDecisionPoint(new ScriptedDecisionPoint(new StepLog(), _ => new Indeterminate("x")), 1, Break, _time);

        await breaker.CheckAsync(Request, Ct);
        await breaker.CheckAsync(Request, Ct);

        breaker.IsOpen.ShouldBeFalse();
    }

    [Fact]
    public void Invalid_settings_are_rejected()
    {
        Should.Throw<ArgumentOutOfRangeException>(() => new CircuitBreakerDecisionPoint(_inner, 0, Break, _time));
        Should.Throw<ArgumentOutOfRangeException>(() => new CircuitBreakerDecisionPoint(_inner, 1, TimeSpan.Zero, _time));
    }

    private async Task OpenAsync()
    {
        _inner.ThrowOnCheck = new InvalidOperationException();
        for (var i = 0; i < 3; i++)
        {
            await Should.ThrowAsync<InvalidOperationException>(async () => await _breaker.CheckAsync(Request, Ct));
        }

        _breaker.IsOpen.ShouldBeTrue();
    }
}
