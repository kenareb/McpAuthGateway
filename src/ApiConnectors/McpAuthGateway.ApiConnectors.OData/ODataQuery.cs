using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Text.Json;
using System.Text.RegularExpressions;
using System.Web;
using McpAuthGateway.Core.Analysis;
using McpAuthGateway.Core.Authorization;
using Microsoft.OData;
using Microsoft.OData.Edm;
using Microsoft.OData.UriParser;

namespace McpAuthGateway.ApiConnectors.OData;

/// <summary>Effective projection of one expanded navigation.</summary>
public sealed record ODataExpansion(string Name, string TargetEntitySet, bool IsCollection, IReadOnlyList<string> Properties);

/// <summary>
/// A tool call parsed and validated against an <see cref="ODataSlice"/>. Raw strings of the model never leave this
/// class: the query is rebuilt from the validated syntax tree. Used by the guard (footprint, normalized arguments)
/// and again by the connector (row constraints, final URI, response projection).
/// </summary>
public sealed class ODataQuery
{
    private static readonly Uri BuildRoot = new("http://odata.invalid/");

    private static readonly HashSet<string> AllowedFunctions = new(StringComparer.Ordinal)
    {
        "contains", "startswith", "endswith", "tolower", "toupper", "length", "trim", "year", "month", "day",
    };

    /// <summary>Comparisons and logical operators. Arithmetic (<c>add</c>, <c>sub</c>, <c>mul</c>, <c>div</c>, <c>divby</c>, <c>mod</c>) and <c>has</c> are not allowed.</summary>
    private static readonly HashSet<BinaryOperatorKind> AllowedBinaryOperators =
    [
        BinaryOperatorKind.Equal, BinaryOperatorKind.NotEqual,
        BinaryOperatorKind.GreaterThan, BinaryOperatorKind.GreaterThanOrEqual,
        BinaryOperatorKind.LessThan, BinaryOperatorKind.LessThanOrEqual,
        BinaryOperatorKind.And, BinaryOperatorKind.Or,
    ];

    private static readonly string[] QueryArguments = ["filter", "select", "expand", "orderby", "top", "skip", "count", "cursor"];
    private static readonly string[] GetArguments = ["id", "select", "expand"];

    private readonly List<AttributeRef> _attributes = [];
    private readonly HashSet<(string, string, AttributeUsage)> _seen = [];
    private readonly List<(IEdmNavigationProperty Navigation, IEdmEntitySet Target, IReadOnlyList<IEdmStructuralProperty> Properties)> _expansions = [];
    private List<IEdmStructuralProperty> _selected = [];
    private SingleValueNode? _filter;
    private OrderByClause? _orderBy;
    private List<IEdmStructuralProperty> _tieBreakers = [];
    private int _filterNodes;

    private ODataQuery(ODataSlice slice, ODataToolBinding binding)
    {
        Slice = slice;
        Binding = binding;
        Policy = slice.Policy(binding.EntitySet);
        Set = slice.EntitySet(binding.EntitySet);
        RangeVariable = new ResourceRangeVariable("$it", new EdmEntityTypeReference(Set.EntityType, false), Set);
    }

    public ODataSlice Slice { get; }

    public ODataToolBinding Binding { get; }

    public ODataEntitySetPolicy Policy { get; }

    public IEdmEntitySet Set { get; }

    public object? Key { get; private set; }

    public long? Top { get; private set; }

    public long? Skip { get; private set; }

    public bool Count { get; private set; }

    /// <summary>Paging state of the cursor, if the call continues a previous page.</summary>
    public ODataPage? Page { get; private set; }

    public string? SkipToken => Page?.SkipToken;

    public IReadOnlyList<string> SelectedProperties => _selected.Select(p => p.Name).ToList();

    public IReadOnlyList<ODataExpansion> Expansions =>
        _expansions.Select(e => new ODataExpansion(e.Navigation.Name, e.Target.Name, e.Navigation.Type.IsCollection(), e.Properties.Select(p => p.Name).ToList())).ToList();

    public AccessFootprint Footprint =>
        new(new ResourceRef(Set.Name, Key is null ? null : Convert.ToString(Key, CultureInfo.InvariantCulture), null), _attributes);

    private ResourceRangeVariable RangeVariable { get; }

    /// <summary>Parses and validates tool arguments; throws <see cref="ODataQueryException"/> with a model-facing message.</summary>
    public static ODataQuery Parse(ODataSlice slice, ODataToolBinding binding, JsonElement arguments)
    {
        ArgumentNullException.ThrowIfNull(slice);
        ArgumentNullException.ThrowIfNull(binding);
        var query = new ODataQuery(slice, binding);
        query.ParseArguments(arguments);
        return query;
    }

    /// <summary>Canonical arguments rebuilt from the syntax tree; parsing them again yields the same query.</summary>
    public JsonElement ToNormalizedArguments()
    {
        var built = Build(downstream: false, constraints: []);
        var parts = HttpUtility.ParseQueryString(built.Query);

        using var stream = new MemoryStream();
        using (var writer = new Utf8JsonWriter(stream))
        {
            writer.WriteStartObject();
            if (Binding.Kind == ODataOperationKind.GetByKey)
            {
                switch (Key)
                {
                    case string text:
                        writer.WriteString("id", text);
                        break;
                    default:
                        writer.WriteNumber("id", Convert.ToInt64(Key, CultureInfo.InvariantCulture));
                        break;
                }
            }

            WriteIfPresent(writer, "filter", parts["$filter"]);
            WriteIfPresent(writer, "select", parts["$select"]);
            WriteIfPresent(writer, "expand", parts["$expand"]);
            WriteIfPresent(writer, "orderby", parts["$orderby"]);
            if (Binding.Kind == ODataOperationKind.Query)
            {
                writer.WriteNumber("top", Top!.Value);
                if (Skip is { } skip)
                {
                    writer.WriteNumber("skip", skip);
                }

                if (Count)
                {
                    writer.WriteBoolean("count", true);
                }

                if (Page is { } page)
                {
                    writer.WriteString("cursor", ODataCursor.Encode(page.SkipToken, page.Top, page.Skip));
                }
            }

            writer.WriteEndObject();
        }

        using var document = JsonDocument.Parse(stream.ToArray());
        return document.RootElement.Clone();
    }

    /// <summary>
    /// Relative request URI (e.g. <c>Products?$filter=…</c>) with the row constraints of the PDP combined on the AST:
    /// <c>(user filter) and (constraint)</c> for the entity set, nested <c>$filter</c> for expanded entity sets.
    /// </summary>
    public string BuildRelativeUri(IReadOnlyList<RowConstraint> constraints)
    {
        ArgumentNullException.ThrowIfNull(constraints);
        foreach (var constraint in constraints)
        {
            if (!Slice.TryGetPolicy(constraint.EntityType, out _))
            {
                throw new ODataEnforcementException($"Row constraint for unknown entity set '{constraint.EntityType}'.");
            }
        }

        var built = Build(downstream: true, constraints);
        return built.AbsoluteUri[BuildRoot.AbsoluteUri.Length..];
    }

    private static void WriteIfPresent(Utf8JsonWriter writer, string name, string? value)
    {
        if (!string.IsNullOrEmpty(value))
        {
            writer.WriteString(name, value);
        }
    }

    private Uri Build(bool downstream, IReadOnlyList<RowConstraint> constraints)
    {
        var filter = _filter;
        if (downstream && Key is not null)
        {
            filter = And(KeyFilter(), filter);
        }

        foreach (var constraint in constraints.Where(c => c.EntityType == Set.Name))
        {
            filter = And(filter, RowConstraintTranslator.Translate(constraint.Predicate, RangeVariable, Set));
        }

        var items = new List<SelectItem>();
        var selected = downstream ? WithConstraintFields(_selected, Set, constraints) : _selected;
        items.AddRange(selected.Select(p => new PathSelectItem(new ODataSelectPath(new PropertySegment(p)))));
        foreach (var (navigation, target, properties) in _expansions)
        {
            var nestedSelected = downstream ? WithConstraintFields(properties, target, constraints) : properties;
            var nested = new SelectExpandClause(nestedSelected.Select(p => (SelectItem)new PathSelectItem(new ODataSelectPath(new PropertySegment(p)))).ToList(), false);
            var targetVariable = new ResourceRangeVariable("$it", new EdmEntityTypeReference(target.EntityType, false), target);
            SingleValueNode? nestedFilter = null;
            foreach (var constraint in constraints.Where(c => c.EntityType == target.Name))
            {
                nestedFilter = And(nestedFilter, RowConstraintTranslator.Translate(constraint.Predicate, targetVariable, target));
            }

            items.Add(new ExpandedNavigationSelectItem(
                new ODataExpandPath(new NavigationPropertySegment(navigation, target)),
                target,
                nested,
                nestedFilter is null ? null : new FilterClause(nestedFilter, targetVariable),
                null, null, null, null, null, null));
        }

        var uri = new ODataUri
        {
            ServiceRoot = BuildRoot,
            Path = new ODataPath(new EntitySetSegment(Set)),
            Filter = filter is null ? null : new FilterClause(filter, RangeVariable),
            SelectAndExpand = new SelectExpandClause(items, false),
            OrderBy = downstream ? WithTieBreakers(_orderBy) : _orderBy,
            // A continued page sends $top and $skip as the server wrote them into its next link (see ODataPage);
            // $top can only shrink, so a cursor never returns more rows than the caller asked for.
            Top = downstream && Page is { Top: { } pageTop } ? Math.Min(pageTop, Top ?? pageTop) : Top,
            Skip = downstream && Page is not null ? Page.Skip : Skip,
            QueryCount = Count ? true : null,
            SkipToken = SkipToken,
        };
        return uri.BuildUri(ODataUrlKeyDelimiter.Parentheses);
    }

    /// <summary>
    /// Appends the fields the row constraints of <paramref name="set"/> refer to, so the response guard can check every
    /// returned row. They are not part of the footprint: the caller never sees them, the response guard projects them
    /// away again.
    /// </summary>
    private static List<IEdmStructuralProperty> WithConstraintFields(IEnumerable<IEdmStructuralProperty> selected, IEdmEntitySet set, IReadOnlyList<RowConstraint> constraints)
    {
        var result = selected.ToList();
        foreach (var name in constraints.Where(c => c.EntityType == set.Name).SelectMany(c => RowConstraintTranslator.Properties(c.Predicate)))
        {
            var property = set.EntityType.FindProperty(name) as IEdmStructuralProperty
                ?? throw new ODataEnforcementException($"Row constraint uses unknown property '{set.Name}.{name}'.");
            if (!result.Contains(property))
            {
                result.Add(property);
            }
        }

        return result;
    }

    /// <summary>
    /// Appends the key fields missing from a user <c>$orderby</c>, so the order is total and server-driven paging
    /// cannot skip or repeat rows. Some services (the public Northwind service among them) build <c>$skiptoken</c>
    /// from the <c>$orderby</c> values only and lose every row that shares the last value of a page.
    /// </summary>
    private OrderByClause? WithTieBreakers(OrderByClause? orderBy)
    {
        if (orderBy is null || _tieBreakers.Count == 0)
        {
            return orderBy;
        }

        var clauses = new List<(SingleValueNode Expression, OrderByDirection Direction)>();
        for (var clause = orderBy; clause is not null; clause = clause.ThenBy)
        {
            clauses.Add((clause.Expression, clause.Direction));
        }

        var source = new ResourceRangeVariableReferenceNode(RangeVariable.Name, RangeVariable);
        clauses.AddRange(_tieBreakers.Select(k => ((SingleValueNode)new SingleValuePropertyAccessNode(source, k), OrderByDirection.Ascending)));

        OrderByClause? result = null;
        for (var i = clauses.Count - 1; i >= 0; i--)
        {
            result = new OrderByClause(result, clauses[i].Expression, clauses[i].Direction, RangeVariable);
        }

        return result;
    }

    private static SingleValueNode? And(SingleValueNode? left, SingleValueNode? right) =>
        left is null ? right : right is null ? left : new BinaryOperatorNode(BinaryOperatorKind.And, left, right);

    private SingleValueNode KeyFilter()
    {
        var keyProperty = Set.EntityType.Key().Single();
        return RowConstraintTranslator.Compare(RangeVariable, keyProperty, BinaryOperatorKind.Equal, Key);
    }

    private void ParseArguments(JsonElement arguments)
    {
        var allowed = (Binding.Kind == ODataOperationKind.Query ? QueryArguments : GetArguments)
            .Where(a => a != "expand" || Policy.Navigations.Count > 0)
            .ToArray();
        var values = new Dictionary<string, JsonElement>(StringComparer.Ordinal);
        if (arguments.ValueKind is not (JsonValueKind.Undefined or JsonValueKind.Null))
        {
            if (arguments.ValueKind != JsonValueKind.Object)
            {
                throw new ODataQueryException("Arguments must be a JSON object.");
            }

            foreach (var property in arguments.EnumerateObject())
            {
                if (!allowed.Contains(property.Name, StringComparer.Ordinal))
                {
                    throw new ODataQueryException($"Unknown argument '{property.Name}'. Allowed: {string.Join(", ", allowed)}.");
                }

                if (property.Value.ValueKind != JsonValueKind.Null)
                {
                    values[property.Name] = property.Value;
                }
            }
        }

        var options = new Dictionary<string, string>(StringComparer.Ordinal);
        AddOption(options, values, "filter");
        AddOption(options, values, "select");
        AddOption(options, values, "expand");
        AddOption(options, values, "orderby");

        var parser = new ODataQueryOptionParser(Slice.Model, Set.EntityType, Set, options)
        {
            Resolver = new ODataUriResolver { EnableCaseInsensitive = false },
        };
        parser.Settings.MaximumExpansionDepth = Slice.Limits.MaxExpandDepth;
        parser.Settings.MaximumExpansionCount = Math.Max(1, Policy.Navigations.Count);

        FilterClause? filter;
        SelectExpandClause? selectExpand;
        OrderByClause? orderBy;
        try
        {
            filter = parser.ParseFilter();
            selectExpand = parser.ParseSelectAndExpand();
            orderBy = parser.ParseOrderBy();
        }
        catch (ODataException ex)
        {
            throw new ODataQueryException("Invalid OData query: " + ex.Message, ex);
        }

        if (Binding.Kind == ODataOperationKind.GetByKey)
        {
            Key = ParseKey(values.TryGetValue("id", out var id) ? id : default);
            var keyProperty = Set.EntityType.Key().Single();
            Record(Set.Name, keyProperty.Name, AttributeUsage.Filtered);
        }
        else
        {
            Top = ReadInteger(values, "top", 1, Slice.Limits.MaxTop) ?? Slice.Limits.DefaultTop;
            Skip = ReadInteger(values, "skip", 0, Slice.Limits.MaxSkip);
            Count = ReadBoolean(values, "count");
            Page = values.TryGetValue("cursor", out var cursor) ? DecodeCursor(cursor) : null;
        }

        if (filter is not null)
        {
            ValidateFilter(filter.Expression);
            _filter = filter.Expression;
        }

        ValidateSelectExpand(selectExpand);
        if (orderBy is not null)
        {
            ValidateOrderBy(orderBy);
            _orderBy = orderBy;
            if (Binding.Kind == ODataOperationKind.Query)
            {
                AddTieBreakers(orderBy);
            }
        }

        if (Binding.Kind == ODataOperationKind.Query)
        {
            RecordPagingKeys();
        }
    }

    /// <summary>
    /// Key fields the downstream query sorts by in addition to the user's <c>$orderby</c> (see
    /// <see cref="WithTieBreakers"/>). Only keys the slice exposes are added; they are in the footprint through
    /// <see cref="RecordPagingKeys"/>.
    /// </summary>
    private void AddTieBreakers(OrderByClause orderBy)
    {
        var sorted = new HashSet<string>(StringComparer.Ordinal);
        for (var clause = orderBy; clause is not null; clause = clause.ThenBy)
        {
            sorted.Add(((SingleValuePropertyAccessNode)clause.Expression).Property.Name);
        }

        _tieBreakers = Set.EntityType.Key()
            .Where(k => !sorted.Contains(k.Name) && Policy.Properties.ContainsKey(k.Name))
            .ToList();
    }

    /// <summary>
    /// Every list reads the key fields, whether or not the caller sorts: they are the tie-breaker of a user
    /// <c>$orderby</c>, the service's default order, and services such as Northwind write their values into
    /// <c>$skiptoken</c>, which reaches the caller in the cursor. So they are in the footprint as
    /// <see cref="AttributeUsage.Paged"/>, and listing needs read access to the key.
    /// </summary>
    private void RecordPagingKeys()
    {
        foreach (var key in Set.EntityType.Key().Where(k => Policy.Properties.ContainsKey(k.Name)))
        {
            Record(Set.Name, key.Name, AttributeUsage.Paged);
        }
    }

    private void AddOption(Dictionary<string, string> options, Dictionary<string, JsonElement> values, string name)
    {
        if (!values.TryGetValue(name, out var value))
        {
            return;
        }

        if (value.ValueKind != JsonValueKind.String)
        {
            throw new ODataQueryException($"Argument '{name}' must be a string.");
        }

        var text = value.GetString()!;
        if (text.Length > Slice.Limits.MaxArgumentLength)
        {
            throw new ODataQueryException($"Argument '{name}' is too long (max {Slice.Limits.MaxArgumentLength} characters).");
        }

        if (!string.IsNullOrWhiteSpace(text))
        {
            options["$" + name] = text;
        }
    }

    private static long? ReadInteger(Dictionary<string, JsonElement> values, string name, long min, long max)
    {
        if (!values.TryGetValue(name, out var value))
        {
            return null;
        }

        if (value.ValueKind != JsonValueKind.Number || !value.TryGetInt64(out var number) || number < min || number > max)
        {
            throw new ODataQueryException($"Argument '{name}' must be an integer between {min} and {max}.");
        }

        return number;
    }

    private static bool ReadBoolean(Dictionary<string, JsonElement> values, string name) =>
        values.TryGetValue(name, out var value) && value.ValueKind switch
        {
            JsonValueKind.True => true,
            JsonValueKind.False => false,
            _ => throw new ODataQueryException($"Argument '{name}' must be a boolean."),
        };

    /// <summary>
    /// The cursor is not signed, so its <c>$top</c>/<c>$skip</c> are caller input and get the same limits as the
    /// <c>top</c>/<c>skip</c> arguments: a cursor must not reach deeper into the result than <c>skip</c> may.
    /// </summary>
    private ODataPage DecodeCursor(JsonElement value) =>
        value.ValueKind == JsonValueKind.String
        && ODataCursor.TryDecodePage(value.GetString()!, out var page)
        && (page!.Top ?? 0) <= Slice.Limits.MaxTop
        && (page.Skip ?? 0) <= Slice.Limits.MaxSkip
            ? page
            : throw new ODataQueryException("Invalid cursor. Pass the cursor exactly as returned by the previous page.");

    private object ParseKey(JsonElement id)
    {
        var keyProperty = Set.EntityType.Key().Single();
        var kind = keyProperty.Type.PrimitiveKind();
        if (id.ValueKind == JsonValueKind.Undefined)
        {
            throw new ODataQueryException("Argument 'id' is required.");
        }

        if (kind == EdmPrimitiveTypeKind.String)
        {
            var text = id.ValueKind == JsonValueKind.String ? id.GetString()! : string.Empty;
            if (Policy.KeyPattern is null || !Regex.IsMatch(text, Policy.KeyPattern, RegexOptions.CultureInvariant, TimeSpan.FromMilliseconds(100)))
            {
                throw new ODataQueryException("Argument 'id' has an invalid format.");
            }

            return text;
        }

        if (kind is EdmPrimitiveTypeKind.Int32 && id.ValueKind == JsonValueKind.Number && id.TryGetInt32(out var number))
        {
            return number;
        }

        throw new ODataQueryException("Argument 'id' must be an integer.");
    }

    private void ValidateFilter(SingleValueNode node)
    {
        if (++_filterNodes > Slice.Limits.MaxFilterNodes)
        {
            throw new ODataQueryException($"The filter is too complex (max {Slice.Limits.MaxFilterNodes} nodes).");
        }

        switch (node)
        {
            case BinaryOperatorNode binary when AllowedBinaryOperators.Contains(binary.OperatorKind):
                ValidateFilter(binary.Left);
                ValidateFilter(binary.Right);
                break;
            case BinaryOperatorNode binary:
                throw Unsupported($"operator {binary.OperatorKind}");
            case UnaryOperatorNode { OperatorKind: UnaryOperatorKind.Not } not:
                ValidateFilter(not.Operand);
                break;
            case UnaryOperatorNode unary:
                throw Unsupported($"operator {unary.OperatorKind}");
            case ConvertNode convert:
                ValidateFilter(convert.Source);
                break;
            case ConstantNode:
                break;
            case SingleValuePropertyAccessNode access:
                Record(Set.Name, RootProperty(access, "filter"), AttributeUsage.Filtered);
                break;
            case SingleValueFunctionCallNode function when AllowedFunctions.Contains(function.Name):
                foreach (var parameter in function.Parameters)
                {
                    ValidateFilter(parameter as SingleValueNode ?? throw Unsupported(parameter.Kind.ToString()));
                }

                break;
            case InNode @in when @in.Right is CollectionConstantNode constants:
                ValidateFilter(@in.Left);
                _filterNodes += constants.Items.Count;
                break;
            default:
                throw Unsupported(node.Kind.ToString());
        }
    }

    private static ODataQueryException Unsupported(string what) =>
        new($"Unsupported filter expression ({what}). Use comparisons (eq, ne, gt, ge, lt, le), and/or/not, in, and the functions {string.Join(", ", AllowedFunctions)} on fields of the entity.");

    private string RootProperty(SingleValuePropertyAccessNode access, string option)
    {
        if (access.Source is not ResourceRangeVariableReferenceNode || !Policy.Properties.ContainsKey(access.Property.Name))
        {
            throw new ODataQueryException($"Field '{access.Property.Name}' cannot be used in {option}.");
        }

        return access.Property.Name;
    }

    private void ValidateOrderBy(OrderByClause orderBy)
    {
        var count = 0;
        for (var clause = orderBy; clause is not null; clause = clause.ThenBy)
        {
            if (++count > Slice.Limits.MaxOrderBy)
            {
                throw new ODataQueryException($"At most {Slice.Limits.MaxOrderBy} orderby fields are allowed.");
            }

            if (clause.Expression is not SingleValuePropertyAccessNode access)
            {
                throw new ODataQueryException("orderby supports plain fields only.");
            }

            Record(Set.Name, RootProperty(access, "orderby"), AttributeUsage.Sorted);
        }
    }

    private void ValidateSelectExpand(SelectExpandClause? clause)
    {
        var selected = new List<IEdmStructuralProperty>();
        foreach (var item in clause?.SelectedItems ?? [])
        {
            switch (item)
            {
                case PathSelectItem path:
                    selected.Add(SelectedProperty(path, Policy, "select"));
                    break;
                case ExpandedNavigationSelectItem expanded:
                    ValidateExpansion(expanded);
                    break;
                case WildcardSelectItem:
                    throw new ODataQueryException("select=* is not allowed; list the fields explicitly.");
                default:
                    throw new ODataQueryException("Unsupported select or expand item.");
            }
        }

        _selected = selected.Count > 0 ? selected.Distinct().ToList() : Policy.DefaultSelect.Select(StructuralProperty(Set)).ToList();
        foreach (var property in _selected)
        {
            Record(Set.Name, property.Name, AttributeUsage.Selected);
        }
    }

    private void ValidateExpansion(ExpandedNavigationSelectItem expanded)
    {
        if (expanded.PathToNavigationProperty.Count != 1 || expanded.PathToNavigationProperty.FirstSegment is not NavigationPropertySegment segment)
        {
            throw new ODataQueryException("Unsupported expand path.");
        }

        var navigation = Policy.Navigations.FirstOrDefault(n => n.Name == segment.NavigationProperty.Name)
            ?? throw new ODataQueryException($"'{segment.NavigationProperty.Name}' cannot be expanded.");

        if (expanded.FilterOption is not null || expanded.OrderByOption is not null || expanded.TopOption is not null
            || expanded.SkipOption is not null || expanded.CountOption is not null || expanded.SearchOption is not null
            || expanded.LevelsOption is not null || expanded.ComputeOption is not null || expanded.ApplyOption is not null)
        {
            throw new ODataQueryException("Inside expand only select is supported, e.g. Order_Details($select=Quantity).");
        }

        if (_expansions.Any(e => e.Navigation.Name == navigation.Name))
        {
            throw new ODataQueryException($"'{navigation.Name}' is expanded twice.");
        }

        var targetPolicy = Slice.Policy(navigation.TargetEntitySet);
        var target = Slice.EntitySet(navigation.TargetEntitySet);
        var properties = new List<IEdmStructuralProperty>();
        foreach (var item in expanded.SelectAndExpand?.SelectedItems ?? [])
        {
            properties.Add(item switch
            {
                PathSelectItem path => SelectedProperty(path, targetPolicy, "expand"),
                ExpandedNavigationSelectItem => throw new ODataQueryException($"Nested expand is not allowed (max depth {Slice.Limits.MaxExpandDepth})."),
                _ => throw new ODataQueryException("Inside expand only select of plain fields is supported."),
            });
        }

        if (properties.Count == 0)
        {
            properties.AddRange(targetPolicy.DefaultSelect.Select(StructuralProperty(target)));
        }

        properties = properties.Distinct().ToList();
        Record(Set.Name, navigation.Name, AttributeUsage.Expanded, navigation.RequiredAction);
        foreach (var property in properties)
        {
            Record(target.Name, property.Name, AttributeUsage.Selected, targetPolicy.Properties[property.Name]);
        }

        _expansions.Add((segment.NavigationProperty, target, properties));
    }

    private static IEdmStructuralProperty SelectedProperty(PathSelectItem path, ODataEntitySetPolicy policy, string option)
    {
        if (path.HasOptions || path.SelectedPath.Count != 1 || path.SelectedPath.FirstSegment is not PropertySegment segment)
        {
            throw new ODataQueryException($"Only plain fields can be listed in {option}; use expand for related entities.");
        }

        return policy.Properties.ContainsKey(segment.Property.Name)
            ? segment.Property
            : throw new ODataQueryException($"Field '{segment.Property.Name}' cannot be used in {option}.");
    }

    private static Func<string, IEdmStructuralProperty> StructuralProperty(IEdmEntitySet set) =>
        name => (IEdmStructuralProperty)set.EntityType.FindProperty(name);

    private void Record(string entitySet, string property, AttributeUsage usage, string? requiredAction = null)
    {
        if (_seen.Add((entitySet, property, usage)))
        {
            _attributes.Add(new AttributeRef(entitySet, property, usage, requiredAction ?? Slice.Policy(entitySet).Properties[property]));
        }
    }
}
