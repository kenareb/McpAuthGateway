using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using McpAuthGateway.Core.Authorization;
using McpAuthGateway.Core.Identity;
using Microsoft.Extensions.Time.Testing;
using Shouldly;
using Xunit;

namespace McpAuthGateway.Core.Tests;

public sealed class CachingDecisionPointTests
{
    private static readonly TimeSpan Ttl = TimeSpan.FromSeconds(15);

    private readonly FakeTimeProvider _time = new();
    private AuthorizationDecision _next = Permit.Unconstrained;

    public CachingDecisionPointTests()
    {
        Inner = new ScriptedDecisionPoint(new StepLog(), _ => _next);
        Cache = new CachingDecisionPoint(Inner, Ttl, _time);
    }

    private ScriptedDecisionPoint Inner { get; }

    private CachingDecisionPoint Cache { get; }

    private static AuthorizationRequest Request(Subject? subject = null, params AttributeRef[] attributes) =>
        AuthorizationRequest.Fine(subject ?? TestData.Alice, "article:list", new ResourceRef("Products", null, null), attributes);

    [Theory]
    [InlineData("permit")]
    [InlineData("deny")]
    public async Task Caches_permit_and_deny(string decision)
    {
        _next = TestData.Decision(decision);

        await Cache.CheckAsync(Request(), CancellationToken.None);
        var second = await Cache.CheckAsync(Request(), CancellationToken.None);

        Inner.CheckCalls.ShouldBe(1);
        (second is Permit).ShouldBe(decision == "permit");
    }

    [Fact]
    public async Task Never_caches_indeterminate()
    {
        _next = new Indeterminate("timeout");

        await Cache.CheckAsync(Request(), CancellationToken.None);
        await Cache.CheckAsync(Request(), CancellationToken.None);

        Inner.CheckCalls.ShouldBe(2);
    }

    [Fact]
    public async Task Entries_expire_after_ttl()
    {
        await Cache.CheckAsync(Request(), CancellationToken.None);
        _time.Advance(Ttl);
        await Cache.CheckAsync(Request(), CancellationToken.None);

        Inner.CheckCalls.ShouldBe(2);
    }

    [Fact]
    public async Task New_policy_version_invalidates_entries()
    {
        await Cache.CheckAsync(Request(), CancellationToken.None);
        Inner.PolicyVersion = "v2";
        await Cache.CheckAsync(Request(), CancellationToken.None);

        Inner.CheckCalls.ShouldBe(2);
    }

    [Fact]
    public async Task Unknown_policy_version_bypasses_cache()
    {
        Inner.ThrowOnVersion = new TimeoutException();

        await Cache.CheckAsync(Request(), CancellationToken.None);
        await Cache.CheckAsync(Request(), CancellationToken.None);

        Inner.CheckCalls.ShouldBe(2);
    }

    [Fact]
    public async Task Different_attributes_are_different_entries()
    {
        await Cache.CheckAsync(Request(null, TestData.Name), CancellationToken.None);
        await Cache.CheckAsync(Request(null, TestData.Name, TestData.Price), CancellationToken.None);

        Inner.CheckCalls.ShouldBe(2);
    }

    [Fact]
    public async Task Attribute_order_does_not_matter()
    {
        await Cache.CheckAsync(Request(null, TestData.Name, TestData.Price), CancellationToken.None);
        await Cache.CheckAsync(Request(null, TestData.Price, TestData.Name), CancellationToken.None);

        Inner.CheckCalls.ShouldBe(1);
    }

    [Fact]
    public async Task Different_roles_are_different_entries()
    {
        var viewer = TestData.Alice with { Roles = new HashSet<string> { "viewer" } };

        await Cache.CheckAsync(Request(TestData.Alice), CancellationToken.None);
        await Cache.CheckAsync(Request(viewer), CancellationToken.None);

        Inner.CheckCalls.ShouldBe(2);
    }

    [Fact]
    public async Task Different_users_are_different_entries()
    {
        var bob = TestData.Alice with { SubjectId = "bob" };

        await Cache.CheckAsync(Request(TestData.Alice), CancellationToken.None);
        await Cache.CheckAsync(Request(bob), CancellationToken.None);

        Inner.CheckCalls.ShouldBe(2);
    }

    [Fact]
    public async Task Batch_asks_inner_only_for_misses_and_keeps_order()
    {
        var pdp = new ScriptedDecisionPoint(new StepLog(), r => r.Attributes.Count == 1 ? Permit.Unconstrained : Deny.Because("no"));
        var cache = new CachingDecisionPoint(pdp, Ttl, _time);
        var withName = Request(null, TestData.Name);
        var withBoth = Request(null, TestData.Name, TestData.Price);
        await cache.CheckAsync(withName, CancellationToken.None);

        var results = await cache.CheckBatchAsync([withBoth, withName], CancellationToken.None);

        (results[0] is Deny).ShouldBeTrue();
        (results[1] is Permit).ShouldBeTrue();
        pdp.Requests.Count.ShouldBe(2);
        pdp.Requests[1].ShouldBe(withBoth);
    }

    [Fact]
    public async Task Overflow_keeps_working()
    {
        var cache = new CachingDecisionPoint(Inner, Ttl, _time, maxEntries: 2);

        for (var i = 0; i < 5; i++)
        {
            await cache.CheckAsync(Request(TestData.Alice with { SubjectId = $"u{i}" }), CancellationToken.None);
        }

        var again = await cache.CheckAsync(Request(TestData.Alice with { SubjectId = "u4" }), CancellationToken.None);

        (again is Permit).ShouldBeTrue();
        Inner.CheckCalls.ShouldBe(5);
    }
}
