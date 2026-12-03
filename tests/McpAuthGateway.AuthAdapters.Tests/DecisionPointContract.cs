using System.Collections.Generic;
using System.Linq;
using System.Threading.Tasks;
using McpAuthGateway.Core.Authorization;
using McpAuthGateway.Core.Identity;
using Shouldly;
using Xunit;

namespace McpAuthGateway.AuthAdapters.Tests;

/// <summary>
/// Reusable contract for <see cref="IAuthorizationDecisionPoint"/> adapters. A derived class supplies a PDP whose policy
/// permits <see cref="PermittedAction"/> for <see cref="PermittedSubject"/> and nothing for <see cref="UnknownSubject"/>.
/// </summary>
public abstract class DecisionPointContract
{
    protected abstract string PermittedAction { get; }

    protected abstract Subject PermittedSubject { get; }

    protected abstract IAuthorizationDecisionPoint CreatePdp();

    protected static Subject UnknownSubject { get; } = Subject("nobody");

    protected static Subject Subject(string id, params string[] roles) =>
        new("https://idp.test/", id, null, "mcp-client", new HashSet<string> { "mcp:tools" }, roles.ToHashSet());

    [Fact]
    public async Task Permits_the_permitted_action()
    {
        var decision = await CreatePdp().CheckAsync(Coarse(PermittedSubject, PermittedAction), TestContext.Current.CancellationToken);

        (decision is Permit).ShouldBeTrue();
    }

    [Fact]
    public async Task Denies_a_subject_without_rights()
    {
        var decision = await CreatePdp().CheckAsync(Coarse(UnknownSubject, PermittedAction), TestContext.Current.CancellationToken);

        (decision is Deny).ShouldBeTrue();
    }

    [Fact]
    public async Task Denies_an_unknown_action()
    {
        var decision = await CreatePdp().CheckAsync(Coarse(PermittedSubject, "unknown:action"), TestContext.Current.CancellationToken);

        (decision is Deny).ShouldBeTrue();
    }

    [Fact]
    public async Task Batch_returns_one_decision_per_request_in_order()
    {
        var pdp = CreatePdp();
        var requests = new[]
        {
            Coarse(UnknownSubject, PermittedAction),
            Coarse(PermittedSubject, PermittedAction),
            Coarse(PermittedSubject, "unknown:action"),
        };

        var batch = await pdp.CheckBatchAsync(requests, TestContext.Current.CancellationToken);

        batch.Count.ShouldBe(3);
        (batch[0] is Deny).ShouldBeTrue();
        (batch[1] is Permit).ShouldBeTrue();
        (batch[2] is Deny).ShouldBeTrue();
    }

    [Fact]
    public async Task Policy_version_is_stable()
    {
        var pdp = CreatePdp();

        var first = await pdp.GetPolicyVersionAsync(TestContext.Current.CancellationToken);
        var second = await pdp.GetPolicyVersionAsync(TestContext.Current.CancellationToken);

        first.ShouldBe(second);
    }

    protected static AuthorizationRequest Coarse(Subject subject, string action) => AuthorizationRequest.Coarse(subject, action, "Test");
}
