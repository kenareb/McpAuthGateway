using System;
using System.Collections.Generic;
using System.Linq;
using Microsoft.AspNetCore.OData.Query;
using Microsoft.OData;
using Microsoft.OData.Edm;
using Microsoft.OData.UriParser;

namespace McpAuthGateway.Samples.NorthwindApi.Security;

/// <summary>A field the query touches, in the PDP's wire format.</summary>
public sealed record TouchedField(string Entity, string Property, string Usage, string Action);

/// <summary>
/// Finds every field a query touches, from the parsed query of this service. Nothing the gateway says about the query
/// is used. Constructs this class does not understand are rejected, never ignored.
/// </summary>
public static class QueryFootprint
{
    /// <exception cref="ODataException">The query uses something the service does not support.</exception>
    public static IReadOnlyList<TouchedField> Of(string entitySet, ODataQueryOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        var fields = new HashSet<TouchedField>();
        var model = options.Context.Model;

        AddSelectExpand(fields, model, Set(model, entitySet), options.SelectExpand?.SelectExpandClause);
        if (options.Filter?.FilterClause is { } filter)
        {
            AddExpression(fields, entitySet, filter.Expression, "Filtered");
        }

        AddOrderBy(fields, entitySet, options.OrderBy?.OrderByClause);
        return fields.ToList();
    }

    private static IEdmEntitySet Set(IEdmModel model, string name) =>
        model.FindDeclaredEntitySet(name) ?? throw new ODataException($"Unknown entity set '{name}'.");

    private static void AddSelectExpand(HashSet<TouchedField> fields, IEdmModel model, IEdmEntitySet set, SelectExpandClause? clause)
    {
        // Without $select the service returns every field, so every field counts as selected.
        if (clause is null || clause.AllSelected)
        {
            foreach (var property in set.EntityType.StructuralProperties())
            {
                Add(fields, set.Name, property.Name, "Selected");
            }
        }

        foreach (var item in clause?.SelectedItems ?? [])
        {
            switch (item)
            {
                case PathSelectItem { SelectedPath: { Count: 1, FirstSegment: PropertySegment segment } }:
                    Add(fields, set.Name, segment.Property.Name, "Selected");
                    break;
                case ExpandedNavigationSelectItem { PathToNavigationProperty: { Count: 1, FirstSegment: NavigationPropertySegment segment }, SearchOption: null, ComputeOption: null, ApplyOption: null, LevelsOption: null } expand:
                    Add(fields, set.Name, segment.NavigationProperty.Name, "Expanded");
                    var target = Set(model, expand.NavigationSource.Name);
                    AddSelectExpand(fields, model, target, expand.SelectAndExpand);
                    if (expand.FilterOption is { } filter)
                    {
                        AddExpression(fields, target.Name, filter.Expression, "Filtered");
                    }

                    AddOrderBy(fields, target.Name, expand.OrderByOption);
                    break;
                default:
                    throw Unsupported(item.GetType().Name);
            }
        }
    }

    private static void AddOrderBy(HashSet<TouchedField> fields, string entitySet, OrderByClause? clause)
    {
        for (; clause is not null; clause = clause.ThenBy)
        {
            AddExpression(fields, entitySet, clause.Expression, "Sorted");
        }
    }

    private static void AddExpression(HashSet<TouchedField> fields, string entitySet, QueryNode node, string usage)
    {
        switch (node)
        {
            case SingleValuePropertyAccessNode { Source: ResourceRangeVariableReferenceNode } access:
                Add(fields, entitySet, access.Property.Name, usage);
                break;
            case BinaryOperatorNode binary:
                AddExpression(fields, entitySet, binary.Left, usage);
                AddExpression(fields, entitySet, binary.Right, usage);
                break;
            case UnaryOperatorNode unary:
                AddExpression(fields, entitySet, unary.Operand, usage);
                break;
            case ConvertNode convert:
                AddExpression(fields, entitySet, convert.Source, usage);
                break;
            case InNode { Right: CollectionConstantNode } membership:
                AddExpression(fields, entitySet, membership.Left, usage);
                break;
            case SingleValueFunctionCallNode { Source: null } function:
                foreach (var argument in function.Parameters)
                {
                    AddExpression(fields, entitySet, argument, usage);
                }

                break;
            case ConstantNode:
                break;
            default:
                throw Unsupported(node.Kind.ToString());
        }
    }

    private static void Add(HashSet<TouchedField> fields, string entitySet, string property, string usage) =>
        fields.Add(new TouchedField(entitySet, property, usage, AccessModel.FieldAction(entitySet, property)));

    private static ODataException Unsupported(string what) => new($"The service does not support '{what}' in queries.");
}
