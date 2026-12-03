using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Text;
using System.Threading.Tasks;
using McpAuthGateway.AuthAdapters.InMemory;
using McpAuthGateway.Core.Authorization;
using McpAuthGateway.Core.Identity;
using Shouldly;
using Xunit;

namespace McpAuthGateway.AuthAdapters.Tests;

public sealed class InMemoryDecisionPointContractTests : DecisionPointContract
{
    protected override string PermittedAction => "article:list";

    protected override Subject PermittedSubject => Subject("carol", "viewer");

    protected override IAuthorizationDecisionPoint CreatePdp() => new InMemoryDecisionPoint(InMemoryDecisionPointTests.Policy());
}

public sealed class InMemoryDecisionPointTests
{
    private const string PolicyJson = """
        {
          // comments are allowed
          "roles": {
            "hr":     { "actions": ["employee:list", "employee:read", "employee:read_sensitive"] },
            "hr_uk":  { "actions": ["employee:list", "employee:read"], "rows": { "Employees": { "property": "Country", "eq": "UK" } } },
            "hr_de":  { "actions": ["employee:list", "employee:read"], "rows": { "Employees": { "property": "Country", "in": ["Germany", "Austria"] } } },
            "viewer": { "actions": ["article:list", "article:read"], "rows": { "Products": { "property": "Discontinued", "eq": false } } },
            "pricing": { "actions": ["price:read"] },
            "buyer":  { "actions": ["article:list"], "rows": { "Products": { "and": [ { "property": "UnitsInStock", "ne": 0 }, { "not": { "property": "CategoryID", "eq": 3 } } ] } } }
          }
        }
        """;


    internal static InMemoryPolicy Policy(Func<string, string, bool>? isKnownTarget = null) =>
        InMemoryPolicy.Parse(Encoding.UTF8.GetBytes(PolicyJson), isKnownTarget);

    [Fact]
    public void Single_role_constraint_applies_as_is()
    {
        var permit = Permitted(Decide("employee:list", "hr_uk"));

        Text(permit.Constraints.ShouldHaveSingleItem()).ShouldBe("Employees: Country Eq [UK]");
    }

    [Fact]
    public void Constraints_of_several_granting_roles_are_combined_with_or()
    {
        var permit = Permitted(Decide("employee:list", "hr_uk", "hr_de"));

        Text(permit.Constraints.ShouldHaveSingleItem()).ShouldBe("Employees: or(Country In [Germany, Austria], Country Eq [UK])");
    }

    [Fact]
    public void A_granting_role_without_constraint_lifts_the_restriction()
    {
        Permitted(Decide("employee:list", "hr", "hr_uk")).Constraints.ShouldBeEmpty();
    }

    [Fact]
    public void A_role_that_does_not_grant_the_action_does_not_lift_the_restriction()
    {
        // pricing has no row constraint on Products, but it does not grant article:list either.
        var permit = Permitted(Decide("article:list", "viewer", "pricing"));

        Text(permit.Constraints.ShouldHaveSingleItem()).ShouldBe("Products: Discontinued Eq [False]");
    }

    [Fact]
    public void Attribute_actions_may_come_from_any_role()
    {
        var decision = Decide("article:list", ["viewer", "pricing"], Attribute("Products", "UnitPrice", "price:read"));

        Text(Permitted(decision).Constraints.ShouldHaveSingleItem()).ShouldBe("Products: Discontinued Eq [False]");
    }

    [Fact]
    public void Missing_action_is_denied()
    {
        var decision = Decide("employee:list", "viewer");

        (decision is Deny { ReasonCode: InMemoryDecisionPoint.ActionDenied }).ShouldBeTrue();
    }

    [Fact]
    public void Unknown_roles_are_ignored()
    {
        (Decide("article:list", "admin", "root") is Deny).ShouldBeTrue();
    }

    [Fact]
    public void Denied_attributes_are_listed()
    {
        var sensitive = Attribute("Employees", "BirthDate", "employee:read_sensitive");
        var name = Attribute("Employees", "LastName", "employee:read");

        var decision = Decide("employee:list", ["hr_uk"], name, sensitive);

        var deny = decision is Deny d ? d : throw new ShouldAssertException($"Expected Deny, got {decision}.");
        deny.ReasonCode.ShouldBe(InMemoryDecisionPoint.AttributeDenied);
        deny.DeniedAttributes.ShouldBe([sensitive]);
    }

    [Fact]
    public void Nested_predicates_are_read()
    {
        var constraint = Permitted(Decide("article:list", "buyer")).Constraints.ShouldHaveSingleItem();

        Text(constraint).ShouldBe("Products: and(UnitsInStock Ne [0], not(CategoryID Eq [3]))");
    }

    [Fact]
    public void Policy_version_is_the_hash_of_the_document()
    {
        var version = Policy().Version;
        var changed = InMemoryPolicy.Parse(Encoding.UTF8.GetBytes(PolicyJson.Replace("comments", "Comments", StringComparison.Ordinal))).Version;

        version.ShouldStartWith("sha256:");
        version.Length.ShouldBe("sha256:".Length + 64);
        changed.ShouldNotBe(version);
    }

    [Theory]
    [InlineData("""{ "roles": { "a": { "actions": ["x"], "extra": 1 } } }""", "unknown member 'extra'")]
    [InlineData("""{ "roles": {}, "version": 2 }""", "unknown member 'version'")]
    [InlineData("""{ "roles": { "a": { } } }""", "actions must be an array")]
    [InlineData("""{ "roles": { "a": { "actions": [""] } } }""", "non-empty strings")]
    [InlineData("""{ "roles": { "a": { "actions": ["x"], "rows": { "E": { "property": "P", "gt": 1 } } } } }""", "unknown member 'gt'")]
    [InlineData("""{ "roles": { "a": { "actions": ["x"], "rows": { "E": { "property": "P", "eq": 1, "ne": 2 } } } } }""", "exactly one of 'eq', 'ne' or 'in'")]
    [InlineData("""{ "roles": { "a": { "actions": ["x"], "rows": { "E": { "property": "P", "in": 1 } } } } }""", "in must be an array")]
    [InlineData("""{ "roles": { "a": { "actions": ["x"], "rows": { "E": { "property": "P", "eq": null } } } } }""", "strings, booleans or numbers")]
    [InlineData("""{ "roles": { "a": { "actions": ["x"], "rows": { "E": { "and": [] } } } } }""", "non-empty array")]
    [InlineData("""{ "roles": { "a": { "actions": ["x"], "rows": { "E": { "and": [1], "or": [2] } } } } }""", "exactly one of")]
    [InlineData("""{ "roles": { "a": { "actions": ["x"], "rows": { "E": { "xor": [] } } } } }""", "unknown member 'xor'")]
    [InlineData("""[]""", "must be a JSON object")]
    [InlineData("""{ "roles": [] }""", "roles must be an object")]
    [InlineData("""{ "roles": { "a": { "actions": ["x"] }, "a": { "actions": ["y"] } } }""", "defined more than once")]
    public void Malformed_policies_fail_the_load(string json, string expected)
    {
        var ex = Should.Throw<InvalidPolicyException>(() => InMemoryPolicy.Parse(Encoding.UTF8.GetBytes(json)));

        ex.Message.ShouldContain(expected);
    }

    [Fact]
    public void Invalid_json_fails_the_load() =>
        Should.Throw<InvalidPolicyException>(() => InMemoryPolicy.Parse("{ \"roles\": "u8));

    [Fact]
    public void Too_deep_predicates_fail_the_load()
    {
        var predicate = """{ "property": "P", "eq": 1 }""";
        for (var i = 0; i < 10; i++)
        {
            predicate = $$"""{ "not": {{predicate}} }""";
        }

        var json = $$"""{ "roles": { "a": { "actions": ["x"], "rows": { "E": {{predicate}} } } } }""";

        Should.Throw<InvalidPolicyException>(() => InMemoryPolicy.Parse(Encoding.UTF8.GetBytes(json))).Message.ShouldContain("nested too deeply");
    }

    [Fact]
    public void Unknown_constraint_targets_fail_the_load()
    {
        var known = new HashSet<(string, string)> { ("Employees", "Country"), ("Products", "Discontinued"), ("Products", "UnitsInStock") };

        var ex = Should.Throw<InvalidPolicyException>(() => Policy((e, p) => known.Contains((e, p))));

        ex.Message.ShouldContain("'Products.CategoryID'");
        ex.Message.ShouldNotContain("'Employees.Country'");
    }

    [Fact]
    public void Missing_policy_file_fails_the_load() =>
        Should.Throw<InvalidPolicyException>(() => InMemoryPolicy.Load(Path.Combine(Path.GetTempPath(), Guid.NewGuid().ToString("N") + ".json")));

    [Fact]
    public void Policy_is_loaded_from_a_file()
    {
        var path = Path.Combine(Path.GetTempPath(), Guid.NewGuid().ToString("N") + ".json");
        File.WriteAllText(path, PolicyJson);
        try
        {
            InMemoryPolicy.Load(path).Roles.Keys.ShouldContain("hr_uk");
        }
        finally
        {
            File.Delete(path);
        }
    }

    [Fact]
    public async Task Fault_throw_surfaces_as_exception()
    {
        var pdp = new InMemoryDecisionPoint(Policy(), InMemoryFault.Throw);

        await Should.ThrowAsync<InvalidOperationException>(async () => await pdp.CheckAsync(Request("article:list", ["viewer"]), TestContext.Current.CancellationToken));
        await Should.ThrowAsync<InvalidOperationException>(async () => await pdp.CheckBatchAsync([Request("article:list", ["viewer"])], TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task Fault_indeterminate_answers_indeterminate()
    {
        var pdp = new InMemoryDecisionPoint(Policy(), InMemoryFault.Indeterminate);

        (await pdp.CheckAsync(Request("article:list", ["viewer"]), TestContext.Current.CancellationToken) is Indeterminate).ShouldBeTrue();
        (await pdp.CheckBatchAsync([Request("article:list", ["viewer"])], TestContext.Current.CancellationToken)).All(IsIndeterminate).ShouldBeTrue();
    }

    [Fact]
    public async Task Fault_delay_trips_the_timeout_decorator()
    {
        var pdp = new TimeoutDecisionPoint(new InMemoryDecisionPoint(Policy(), InMemoryFault.Delay, TimeSpan.FromSeconds(5)), TimeSpan.FromMilliseconds(50));

        await Should.ThrowAsync<TimeoutException>(async () => await pdp.CheckAsync(Request("article:list", ["viewer"]), TestContext.Current.CancellationToken));
    }

    private static AuthorizationDecision Decide(string action, params string[] roles) => Decide(action, roles, []);

    private static AuthorizationDecision Decide(string action, string[] roles, params AttributeRef[] attributes) =>
        new InMemoryDecisionPoint(Policy()).Decide(Request(action, roles, attributes));

    private static AuthorizationRequest Request(string action, string[] roles, params AttributeRef[] attributes) =>
        AuthorizationRequest.Fine(
            new Subject("https://idp.test/", "user", null, "mcp-client", new HashSet<string>(), roles.ToHashSet()),
            action,
            new ResourceRef("Test", null, null),
            attributes);

    private static AttributeRef Attribute(string entity, string property, string action) => new(entity, property, AttributeUsage.Selected, action);

    private static bool IsIndeterminate(AuthorizationDecision decision) => decision is Indeterminate;

    private static string Text(RowConstraint constraint) => $"{constraint.EntityType}: {Text(constraint.Predicate)}";

    private static string Text(RowPredicate predicate) => predicate switch
    {
        ComparisonPredicate c => $"{c.Property} {c.Operator} [{string.Join(", ", c.Values.Select(v => Convert.ToString(v, CultureInfo.InvariantCulture)))}]",
        AndPredicate a => $"and({string.Join(", ", a.Operands.Select(Text))})",
        OrPredicate o => $"or({string.Join(", ", o.Operands.Select(Text))})",
        NotPredicate n => $"not({Text(n.Operand)})",
    };

    private static Permit Permitted(AuthorizationDecision decision)
    {
        return decision is Permit permit ? permit : throw new ShouldAssertException($"Expected Permit, got {decision}.");
    }
}
