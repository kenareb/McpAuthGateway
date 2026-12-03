using System.Collections.Generic;

namespace McpAuthGateway.Core.Authorization;

/// <summary>Protocol-neutral row restriction; the connector translates it into its query language.</summary>
public sealed record RowConstraint(string EntityType, RowPredicate Predicate);

public enum ComparisonOperator
{
    Eq,
    Ne,
    In,
}

/// <param name="Values">One value for <see cref="ComparisonOperator.Eq"/>/<see cref="ComparisonOperator.Ne"/>, any number for <see cref="ComparisonOperator.In"/>.</param>
public sealed record ComparisonPredicate(string Property, ComparisonOperator Operator, IReadOnlyList<object> Values);

public sealed record AndPredicate(IReadOnlyList<RowPredicate> Operands);

public sealed record OrPredicate(IReadOnlyList<RowPredicate> Operands);

public sealed record NotPredicate(RowPredicate Operand);

public union RowPredicate(ComparisonPredicate, AndPredicate, OrPredicate, NotPredicate);
