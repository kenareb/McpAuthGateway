using System.Collections.Generic;

namespace McpAuthGateway.Core.Authorization;

/// <summary>Allowed. The row constraints are mandatory and must be enforced.</summary>
public sealed record Permit(IReadOnlyList<RowConstraint> Constraints)
{
    public static Permit Unconstrained { get; } = new([]);
}

/// <param name="ReasonCode">Internal reason for the audit log, never sent to the client.</param>
public sealed record Deny(string ReasonCode, IReadOnlyList<AttributeRef> DeniedAttributes)
{
    public static Deny Because(string reasonCode) => new(reasonCode, []);
}

/// <summary>No decision possible (error, timeout). Treated like <see cref="Deny"/>.</summary>
public sealed record Indeterminate(string Error);

public union AuthorizationDecision(Permit, Deny, Indeterminate);
