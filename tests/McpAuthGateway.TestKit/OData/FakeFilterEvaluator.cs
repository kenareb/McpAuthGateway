using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using Microsoft.OData.UriParser;

namespace McpAuthGateway.TestKit.OData;

/// <summary>Evaluates an OData filter/orderby AST over a <see cref="FakeRow"/> (the subset the gateway emits).</summary>
public static class FakeFilterEvaluator
{
    public static IComparer<object?> Comparer { get; } = Comparer<object?>.Create(Compare);

    public static object? Evaluate(QueryNode node, FakeRow row)
    {
        ArgumentNullException.ThrowIfNull(row);
        return node switch
        {
            ConstantNode constant => constant.Value,
            ConvertNode convert => Evaluate(convert.Source, row),
            SingleValuePropertyAccessNode access => row.GetValueOrDefault(access.Property.Name),
            UnaryOperatorNode { OperatorKind: UnaryOperatorKind.Not } unary => Evaluate(unary.Operand, row) is bool b ? !b : null,
            UnaryOperatorNode { OperatorKind: UnaryOperatorKind.Negate } unary => -Convert.ToDecimal(Evaluate(unary.Operand, row), CultureInfo.InvariantCulture),
            BinaryOperatorNode binary => Binary(binary, row),
            InNode @in when @in.Right is CollectionConstantNode constants => constants.Items.Any(c => Compare(Evaluate(@in.Left, row), ((ConstantNode)c).Value) == 0),
            SingleValueFunctionCallNode function => Function(function, row),
            _ => throw new NotSupportedException($"Fake OData server cannot evaluate {node.Kind}."),
        };
    }

    private static object? Binary(BinaryOperatorNode node, FakeRow row)
    {
        if (node.OperatorKind is BinaryOperatorKind.And or BinaryOperatorKind.Or)
        {
            var left = Evaluate(node.Left, row) is true;
            var right = Evaluate(node.Right, row) is true;
            return node.OperatorKind == BinaryOperatorKind.And ? left && right : left || right;
        }

        var l = Evaluate(node.Left, row);
        var r = Evaluate(node.Right, row);
        return node.OperatorKind switch
        {
            BinaryOperatorKind.Equal => Compare(l, r) == 0,
            BinaryOperatorKind.NotEqual => Compare(l, r) != 0,
            BinaryOperatorKind.GreaterThan => l is not null && r is not null && Compare(l, r) > 0,
            BinaryOperatorKind.GreaterThanOrEqual => l is not null && r is not null && Compare(l, r) >= 0,
            BinaryOperatorKind.LessThan => l is not null && r is not null && Compare(l, r) < 0,
            BinaryOperatorKind.LessThanOrEqual => l is not null && r is not null && Compare(l, r) <= 0,
            BinaryOperatorKind.Add => ToDecimal(l) + ToDecimal(r),
            BinaryOperatorKind.Subtract => ToDecimal(l) - ToDecimal(r),
            BinaryOperatorKind.Multiply => ToDecimal(l) * ToDecimal(r),
            _ => throw new NotSupportedException($"Fake OData server cannot evaluate operator {node.OperatorKind}."),
        };
    }

    private static object? Function(SingleValueFunctionCallNode node, FakeRow row)
    {
        var args = node.Parameters.Select(p => Evaluate(p, row)).ToList();
        string Text(int i) => args[i] as string ?? string.Empty;
        return node.Name switch
        {
            "contains" => Text(0).Contains(Text(1), StringComparison.Ordinal),
            "startswith" => Text(0).StartsWith(Text(1), StringComparison.Ordinal),
            "endswith" => Text(0).EndsWith(Text(1), StringComparison.Ordinal),
            "tolower" => Text(0).ToLowerInvariant(),
            "toupper" => Text(0).ToUpperInvariant(),
            "trim" => Text(0).Trim(),
            "length" => Text(0).Length,
            "year" => (args[0] as DateTimeOffset?)?.Year,
            "month" => (args[0] as DateTimeOffset?)?.Month,
            "day" => (args[0] as DateTimeOffset?)?.Day,
            _ => throw new NotSupportedException($"Fake OData server cannot evaluate function {node.Name}."),
        };
    }

    private static decimal ToDecimal(object? value) => Convert.ToDecimal(value, CultureInfo.InvariantCulture);

    private static int Compare(object? left, object? right)
    {
        if (left is null || right is null)
        {
            return left is null && right is null ? 0 : left is null ? -1 : 1;
        }

        if (IsNumber(left) && IsNumber(right))
        {
            return ToDecimal(left).CompareTo(ToDecimal(right));
        }

        return (left, right) switch
        {
            (string a, string b) => string.CompareOrdinal(a, b),
            (bool a, bool b) => a.CompareTo(b),
            (DateTimeOffset a, DateTimeOffset b) => a.CompareTo(b),
            _ => string.CompareOrdinal(Convert.ToString(left, CultureInfo.InvariantCulture), Convert.ToString(right, CultureInfo.InvariantCulture)),
        };
    }

    private static bool IsNumber(object value) => value is byte or short or int or long or decimal or double or float;
}
