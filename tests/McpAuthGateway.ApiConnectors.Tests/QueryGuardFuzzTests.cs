using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Text.Json;
using System.Text.RegularExpressions;
using System.Threading;
using CsCheck;
using McpAuthGateway.ApiConnectors.Northwind;
using McpAuthGateway.ApiConnectors.OData;
using McpAuthGateway.Core.Authorization;
using McpAuthGateway.TestKit.OData;
using Microsoft.OData.UriParser;
using Shouldly;
using Xunit;

namespace McpAuthGateway.ApiConnectors.Tests;

/// <summary>
/// Property-based tests of the query guard and the query rewriting (plan section 13) with CsCheck: filters come from a
/// small grammar over the Products slice that mixes allowed and forbidden constructs, plus arbitrary strings.
/// </summary>
public sealed class QueryGuardFuzzTests
{
    private const int Iterations = 2000;

    private static readonly string[] Properties = ["ProductID", "ProductName", "Discontinued", "UnitPrice", "UnitsInStock", "QuantityPerUnit"];

    private static readonly Gen<string> Literal = Gen.OneOf(
        Gen.Int[-5, 100].Select(i => i.ToString(CultureInfo.InvariantCulture)),
        Gen.Decimal[0m, 100m].Select(d => Math.Round(d, 2).ToString(CultureInfo.InvariantCulture)),
        Gen.String[Gen.Char["abcxyz 0'"], 0, 6].Select(s => "'" + s.Replace("'", "''", StringComparison.Ordinal) + "'"),
        Gen.OneOf("true", "false", "null", "'unterminated", "@p", "$it", "1.5e3", "2026-01-01T00:00:00Z"));

    private static readonly Gen<string> Operand = Gen.OneOf(
        Gen.OneOf(Properties),
        Gen.OneOf("Secret", "productname", "Order_Details/Quantity", "Category/CategoryName", "UnitPrice add 1"),
        Gen.OneOf(Properties).Select(p => $"tolower({p})"),
        Gen.OneOf(Properties).Select(p => $"length({p})"),
        Gen.OneOf(Properties).Select(p => $"substring({p},1)"),
        Literal);

    private static readonly Gen<string> Comparison =
        Gen.Select(Operand, Gen.OneOf("eq", "ne", "gt", "ge", "lt", "le", "has", "in"), Operand, (l, op, r) => $"{l} {op} {r}");

    private static readonly Gen<string> Function = Gen.OneOf(
        Gen.Select(Gen.OneOf("contains", "startswith", "endswith", "matchesPattern"), Gen.OneOf(Properties), Literal, (f, p, l) => $"{f}({p},{l})"),
        Gen.OneOf("Order_Details/any(d: d/Quantity gt 5)", "Order_Details/all(d: true)", "isof(Discontinued, Edm.Boolean)", "true", "false"));

    private static readonly Gen<string> Filter = Expression(3);

    private static readonly Gen<string> Noise = Gen.OneOf(
        Gen.String,
        Gen.String[Gen.Char["()'eqandornot $/@,ProductIDUnitPrice0123456789"], 0, 40]);

    [Fact]
    public void Guard_never_fails_with_anything_but_a_validation_error()
    {
        Gen.OneOf(Filter, Noise).Sample(filter =>
        {
            try
            {
                ParseFilter(filter);
            }
            catch (ODataQueryException)
            {
            }
        }, iter: Iterations);
    }

    [Fact]
    public void Accepted_filters_normalize_idempotently()
    {
        Filter.Sample(filter =>
        {
            if (TryParse(filter) is not { } query)
            {
                return;
            }

            var normalized = query.ToNormalizedArguments();
            var again = ODataQuery.Parse(NorthwindModel.Slice, ODataTestData.Binding("QueryProducts"), normalized);

            again.ToNormalizedArguments().GetRawText().ShouldBe(normalized.GetRawText(), filter);
            ODataTestData.Attributes(again).ShouldBe(ODataTestData.Attributes(query), filter);
        }, iter: Iterations);
    }

    [Fact]
    public void Every_property_in_an_accepted_filter_counts_as_access()
    {
        Filter.Sample(filter =>
        {
            if (TryParse(filter) is not { } query)
            {
                return;
            }

            var filtered = query.Footprint.Attributes.Where(a => a.Usage == AttributeUsage.Filtered).Select(a => a.Property).ToHashSet();
            foreach (var property in Properties.Where(p => Regex.IsMatch(WithoutStrings(filter), $@"\b{p}\b")))
            {
                filtered.ShouldContain(property, filter);
            }
        }, iter: Iterations);
    }

    [Fact]
    public void Row_constraint_always_confines_the_rewritten_filter()
    {
        var constraint = new RowConstraint("Products", new ComparisonPredicate("Discontinued", ComparisonOperator.Eq, [false]));
        var data = FakeNorthwindData.Create().Products;
        var set = NorthwindModel.Slice.EntitySet("Products");
        var accepted = 0;
        var evaluated = 0;

        Filter.Sample(filter =>
        {
            if (TryParse(filter) is not { } query)
            {
                return;
            }

            Interlocked.Increment(ref accepted);

            var rewritten = ODataTestData.Options(query.BuildRelativeUri([constraint]))["$filter"];
            var parsed = new ODataQueryOptionParser(NorthwindModel.Slice.Model, set.EntityType, set, new Dictionary<string, string> { ["$filter"] = rewritten }).ParseFilter();

            // Structure: (user filter) and (constraint) at the root, whatever the user wrote.
            var root = parsed.Expression as BinaryOperatorNode;
            root.ShouldNotBeNull(rewritten);
            root.OperatorKind.ShouldBe(BinaryOperatorKind.And, rewritten);
            rewritten.ShouldEndWith(" and Discontinued eq false", Case.Sensitive, rewritten);

            // Semantics on the fake data: no discontinued product passes.
            foreach (var row in data.Where(r => r["Discontinued"] is true))
            {
                try
                {
                    (FakeFilterEvaluator.Evaluate(parsed.Expression, row) is true).ShouldBeFalse(rewritten);
                    Interlocked.Increment(ref evaluated);
                }
                catch (NotSupportedException)
                {
                    // The fake evaluator does not cover every function; the structural check above still holds.
                }
            }
        }, iter: Iterations);

        // Guard against a vacuous property: enough generated filters must pass the guard and be evaluated.
        accepted.ShouldBeGreaterThan(Iterations / 20);
        evaluated.ShouldBeGreaterThan(Iterations / 20);
    }

    private static Gen<string> Expression(int depth)
    {
        var atom = Gen.Frequency((4, (IGen<string>)Comparison), (2, (IGen<string>)Function));
        if (depth == 0)
        {
            return atom;
        }

        var inner = Expression(depth - 1);
        return Gen.Frequency(
            (4, (IGen<string>)atom),
            (2, (IGen<string>)Gen.Select(inner, Gen.OneOf("and", "or"), inner, (l, op, r) => $"{l} {op} {r}")),
            (1, (IGen<string>)inner.Select(e => $"not ({e})")),
            (1, (IGen<string>)inner.Select(e => $"({e})")),
            (1, (IGen<string>)inner.Select(e => $"({e}")));
    }

    private static ODataQuery ParseFilter(string filter) =>
        ODataQuery.Parse(NorthwindModel.Slice, ODataTestData.Binding("QueryProducts"), JsonSerializer.SerializeToElement(new { filter }));

    private static ODataQuery? TryParse(string filter)
    {
        try
        {
            return ParseFilter(filter);
        }
        catch (ODataQueryException)
        {
            return null;
        }
    }

    private static string WithoutStrings(string filter) => Regex.Replace(filter, "'([^']|'')*'", "''");
}
