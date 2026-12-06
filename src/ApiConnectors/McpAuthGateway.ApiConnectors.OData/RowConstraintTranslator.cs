using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Text.Json;
using McpAuthGateway.Core.Authorization;
using Microsoft.OData;
using Microsoft.OData.Edm;
using Microsoft.OData.UriParser;

namespace McpAuthGateway.ApiConnectors.OData;

/// <summary>
/// Translates the neutral <see cref="RowPredicate"/> of the PDP into an OData filter AST. Properties must exist in the
/// model; values are converted to the property's EDM type and serialized as OData literals (never string concatenation).
/// Any mismatch throws <see cref="ODataEnforcementException"/>, so the call fails closed.
/// </summary>
public static class RowConstraintTranslator
{
    public static SingleValueNode Translate(RowPredicate predicate, ResourceRangeVariable rangeVariable, IEdmEntitySet set)
    {
        ArgumentNullException.ThrowIfNull(rangeVariable);
        ArgumentNullException.ThrowIfNull(set);
        return predicate switch
        {
            ComparisonPredicate comparison => Comparison(comparison, rangeVariable, set),
            AndPredicate and => Fold(and.Operands, BinaryOperatorKind.And, true, rangeVariable, set),
            OrPredicate or => Fold(or.Operands, BinaryOperatorKind.Or, false, rangeVariable, set),
            NotPredicate not => new UnaryOperatorNode(UnaryOperatorKind.Not, Translate(not.Operand, rangeVariable, set)),
        };
    }

    /// <summary>Names of all properties a predicate refers to, in order of appearance, without duplicates.</summary>
    public static IReadOnlyList<string> Properties(RowPredicate predicate)
    {
        var names = new List<string>();
        Collect(predicate);
        return names;

        void Collect(RowPredicate node)
        {
            switch (node)
            {
                case ComparisonPredicate comparison when !names.Contains(comparison.Property):
                    names.Add(comparison.Property);
                    break;
                case AndPredicate and:
                    and.Operands.ToList().ForEach(Collect);
                    break;
                case OrPredicate or:
                    or.Operands.ToList().ForEach(Collect);
                    break;
                case NotPredicate not:
                    Collect(not.Operand);
                    break;
            }
        }
    }

    /// <summary><c>property op value</c> with a typed constant.</summary>
    public static SingleValueNode Compare(ResourceRangeVariable rangeVariable, IEdmStructuralProperty property, BinaryOperatorKind kind, object? value)
    {
        ArgumentNullException.ThrowIfNull(rangeVariable);
        ArgumentNullException.ThrowIfNull(property);
        var source = new ResourceRangeVariableReferenceNode(rangeVariable.Name, rangeVariable);
        return new BinaryOperatorNode(kind, new SingleValuePropertyAccessNode(source, property), Constant(property, value));
    }

    private static SingleValueNode Comparison(ComparisonPredicate comparison, ResourceRangeVariable rangeVariable, IEdmEntitySet set)
    {
        if (set.EntityType.FindProperty(comparison.Property) is not IEdmStructuralProperty property)
        {
            throw new ODataEnforcementException($"Row constraint uses unknown property '{set.Name}.{comparison.Property}'.");
        }

        return comparison.Operator switch
        {
            ComparisonOperator.Eq => Compare(rangeVariable, property, BinaryOperatorKind.Equal, Single(comparison)),
            ComparisonOperator.Ne => Compare(rangeVariable, property, BinaryOperatorKind.NotEqual, Single(comparison)),
            ComparisonOperator.In => comparison.Values.Count == 0
                ? Literal(false)
                : comparison.Values.Select(v => Compare(rangeVariable, property, BinaryOperatorKind.Equal, v))
                    .Aggregate((left, right) => new BinaryOperatorNode(BinaryOperatorKind.Or, left, right)),
            _ => throw new ODataEnforcementException($"Unsupported comparison operator '{comparison.Operator}'."),
        };
    }

    private static object? Single(ComparisonPredicate comparison) =>
        comparison.Values.Count == 1
            ? comparison.Values[0]
            : throw new ODataEnforcementException($"Operator '{comparison.Operator}' needs exactly one value.");

    private static SingleValueNode Fold(IReadOnlyList<RowPredicate> operands, BinaryOperatorKind kind, bool identity, ResourceRangeVariable rangeVariable, IEdmEntitySet set) =>
        operands.Count == 0
            ? Literal(identity)
            : operands.Select(o => Translate(o, rangeVariable, set)).Aggregate((left, right) => new BinaryOperatorNode(kind, left, right));

    private static ConstantNode Literal(bool value) =>
        new(value, value ? "true" : "false", EdmCoreModel.Instance.GetBoolean(false));

    private static ConstantNode Constant(IEdmStructuralProperty property, object? value)
    {
        var type = property.Type.AsPrimitive();
        if (value is null || (value is JsonElement { ValueKind: JsonValueKind.Null }))
        {
            return new ConstantNode(null, "null", type);
        }

        var clr = ConvertValue(Unwrap(value), type.PrimitiveKind(), property.Name);
        return new ConstantNode(clr, ODataUriUtils.ConvertToUriLiteral(clr, ODataVersion.V4), type);
    }

    private static object Unwrap(object value) => value switch
    {
        JsonElement { ValueKind: JsonValueKind.String } json => json.GetString()!,
        JsonElement { ValueKind: JsonValueKind.Number } json => json.GetDecimal(),
        JsonElement { ValueKind: JsonValueKind.True } => true,
        JsonElement { ValueKind: JsonValueKind.False } => false,
        JsonElement json => throw new ODataEnforcementException($"Unsupported constraint value kind '{json.ValueKind}'."),
        _ => value,
    };

    private static object ConvertValue(object value, EdmPrimitiveTypeKind kind, string property)
    {
        try
        {
            return kind switch
            {
                EdmPrimitiveTypeKind.String when value is string text => text,
                EdmPrimitiveTypeKind.Boolean when value is bool flag => flag,
                EdmPrimitiveTypeKind.Int16 when IsIntegral(value) => Convert.ToInt16(value, CultureInfo.InvariantCulture),
                EdmPrimitiveTypeKind.Int32 when IsIntegral(value) => Convert.ToInt32(value, CultureInfo.InvariantCulture),
                EdmPrimitiveTypeKind.Int64 when IsIntegral(value) => Convert.ToInt64(value, CultureInfo.InvariantCulture),
                EdmPrimitiveTypeKind.Decimal when IsNumber(value) => Convert.ToDecimal(value, CultureInfo.InvariantCulture),
                EdmPrimitiveTypeKind.Double when IsNumber(value) => Convert.ToDouble(value, CultureInfo.InvariantCulture),
                EdmPrimitiveTypeKind.Single when IsNumber(value) => Convert.ToSingle(value, CultureInfo.InvariantCulture),
                EdmPrimitiveTypeKind.DateTimeOffset when value is DateTimeOffset date => date,
                EdmPrimitiveTypeKind.DateTimeOffset when value is string text => DateTimeOffset.Parse(text, CultureInfo.InvariantCulture),
                _ => throw new ODataEnforcementException($"Constraint value for '{property}' does not match its type {kind}."),
            };
        }
        catch (Exception ex) when (ex is FormatException or OverflowException or InvalidCastException)
        {
            throw new ODataEnforcementException($"Constraint value for '{property}' does not match its type {kind}.", ex);
        }
    }

    private static bool IsIntegral(object value) => value switch
    {
        byte or sbyte or short or ushort or int or uint or long => true,
        decimal number => decimal.Truncate(number) == number,
        _ => false,
    };

    private static bool IsNumber(object value) => value is byte or sbyte or short or ushort or int or uint or long or decimal or double or float;
}
