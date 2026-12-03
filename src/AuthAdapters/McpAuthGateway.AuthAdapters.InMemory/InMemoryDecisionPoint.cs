using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using McpAuthGateway.Core.Authorization;

namespace McpAuthGateway.AuthAdapters.InMemory;

/// <summary>Injected failure for fail-closed tests and demos.</summary>
public enum InMemoryFault
{
    None,

    /// <summary>Every check throws.</summary>
    Throw,

    /// <summary>Every check answers <see cref="Indeterminate"/>.</summary>
    Indeterminate,

    /// <summary>Every check waits for the configured delay first (exceeds the PDP timeout).</summary>
    Delay,
}

/// <summary>
/// Reference PDP evaluating an <see cref="InMemoryPolicy"/>, deterministic and side-effect free.
/// <list type="bullet">
/// <item>The action must be granted by at least one role of the subject; every attribute's required action by any role.</item>
/// <item>Row constraints come only from the roles that grant the action: per entity type they are combined with
/// <c>or</c>, and a granting role without a constraint for that entity type lifts the restriction.</item>
/// </list>
/// </summary>
public sealed class InMemoryDecisionPoint : IAuthorizationDecisionPoint
{
    public const string ProviderName = "InMemory";
    public const string ActionDenied = "action_denied";
    public const string AttributeDenied = "attribute_denied";

    private readonly InMemoryPolicy _policy;

    public InMemoryDecisionPoint(InMemoryPolicy policy, InMemoryFault fault = InMemoryFault.None, TimeSpan faultDelay = default)
    {
        ArgumentNullException.ThrowIfNull(policy);
        _policy = policy;
        Fault = fault;
        FaultDelay = faultDelay;
    }

    public InMemoryFault Fault { get; set; }

    public TimeSpan FaultDelay { get; set; }

    public async ValueTask<AuthorizationDecision> CheckAsync(AuthorizationRequest request, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(request);
        if (await InjectFaultAsync(ct).ConfigureAwait(false) is { } fault)
        {
            return fault;
        }

        return Decide(request);
    }

    public async ValueTask<IReadOnlyList<AuthorizationDecision>> CheckBatchAsync(IReadOnlyList<AuthorizationRequest> requests, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(requests);
        if (await InjectFaultAsync(ct).ConfigureAwait(false) is { } fault)
        {
            return requests.Select(_ => fault).ToList();
        }

        return requests.Select(Decide).ToList();
    }

    public ValueTask<string?> GetPolicyVersionAsync(CancellationToken ct) => ValueTask.FromResult<string?>(_policy.Version);

    public AuthorizationDecision Decide(AuthorizationRequest request)
    {
        ArgumentNullException.ThrowIfNull(request);
        var roles = request.Subject.Roles
            .Order(StringComparer.Ordinal)
            .Select(r => _policy.Roles.GetValueOrDefault(r))
            .OfType<InMemoryRole>()
            .ToList();

        var granting = roles.Where(r => r.Actions.Contains(request.Action)).ToList();
        if (granting.Count == 0)
        {
            return Deny.Because(ActionDenied);
        }

        var denied = request.Attributes.Where(a => !roles.Any(r => r.Actions.Contains(a.RequiredAction))).ToList();
        if (denied.Count > 0)
        {
            return new Deny(AttributeDenied, denied);
        }

        return new Permit(Constraints(granting));
    }

    private static List<RowConstraint> Constraints(List<InMemoryRole> granting)
    {
        var constraints = new List<RowConstraint>();
        foreach (var entity in granting.SelectMany(r => r.Rows.Keys).Distinct().Order(StringComparer.Ordinal))
        {
            if (granting.Any(r => !r.Rows.ContainsKey(entity)))
            {
                continue;
            }

            var predicates = granting.Select(r => r.Rows[entity]).ToList();
            constraints.Add(new RowConstraint(entity, predicates.Count == 1 ? predicates[0] : new OrPredicate(predicates)));
        }

        return constraints;
    }

    private async ValueTask<AuthorizationDecision?> InjectFaultAsync(CancellationToken ct)
    {
        switch (Fault)
        {
            case InMemoryFault.Throw:
                throw new InvalidOperationException("Injected PDP failure.");
            case InMemoryFault.Indeterminate:
                return new Indeterminate("injected");
            case InMemoryFault.Delay:
                await Task.Delay(FaultDelay, ct).ConfigureAwait(false);
                return null;
            default:
                return null;
        }
    }
}
