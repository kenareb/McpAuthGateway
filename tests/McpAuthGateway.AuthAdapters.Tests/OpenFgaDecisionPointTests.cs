using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Text;
using System.Threading.Tasks;
using McpAuthGateway.AuthAdapters.OpenFga;
using McpAuthGateway.Core.Authorization;
using McpAuthGateway.Core.Identity;
using Microsoft.Extensions.Time.Testing;
using Shouldly;
using Xunit;

namespace McpAuthGateway.AuthAdapters.Tests;

/// <summary>The OpenFGA adapter passes the port contract against a fake OpenFGA API.</summary>
public sealed class OpenFgaDecisionPointContractTests : DecisionPointContract
{
    protected override string PermittedAction => "article:list";

    protected override Subject PermittedSubject { get; } = Subject("carol", "viewer");

    protected override IAuthorizationDecisionPoint CreatePdp() => OpenFgaDecisionPointTests.Create(OpenFgaDecisionPointTests.Demo()).Pdp;
}

public sealed class OpenFgaDecisionPointTests
{
    private static readonly AttributeRef Name = new("Products", "ProductName", AttributeUsage.Selected, "article:read");
    private static readonly AttributeRef Price = new("Products", "UnitPrice", AttributeUsage.Selected, "price:read");

    private static readonly Dictionary<string, string[]> Grants = new()
    {
        ["viewer"] = ["article:list", "article:read"],
        ["buyer"] = ["article:list", "article:read"],
        ["sales"] = ["article:list", "article:read", "price:read"],
        ["hr_uk"] = ["employee:list"],
        ["hr_de"] = ["employee:list"],
        ["hr_multi"] = ["employee:list"],
    };

    private static readonly Dictionary<string, string[]> Filters = new()
    {
        ["viewer"] = ["products_active"],
        ["buyer"] = ["products_in_stock"],
        ["hr_uk"] = ["employees_uk"],
        ["hr_de"] = ["employees_de"],
        ["hr_multi"] = ["employees_uk", "employees_sales"],
    };

    private const string RowFiltersJson = """
        {
          "description": "test",
          "rowFilters": {
            "products_active":   { "entity": "Products",  "predicate": { "property": "Discontinued", "eq": false } },
            "products_in_stock": { "entity": "Products",  "predicate": { "property": "UnitsInStock", "ne": 0 } },
            "employees_uk":      { "entity": "Employees", "predicate": { "property": "Country", "eq": "UK" } },
            "employees_de":      { "entity": "Employees", "predicate": { "property": "Country", "in": ["Germany", "Austria"] } },
            "employees_sales":   { "entity": "Employees", "predicate": { "property": "Title", "eq": "Sales Representative" } }
          }
        }
        """;

    internal static FakeOpenFga Demo() => new(FakeOpenFga.DemoTuples(Grants, Filters));

    [Fact]
    public async Task Roles_are_checked_as_usersets_and_no_user_id_is_sent()
    {
        var (pdp, fga) = Create(Demo());

        (await pdp.CheckAsync(Request(["viewer"], "article:list", Name), TestContext.Current.CancellationToken) is Permit).ShouldBeTrue();

        var check = fga.Requests.Single(r => r.PathAndQuery.EndsWith("/batch-check", StringComparison.Ordinal)).Body!.Value;
        check.GetProperty("authorization_model_id").GetString().ShouldBe(FakeOpenFga.ModelId);
        var keys = check.GetProperty("checks").EnumerateArray().Select(c => c.GetProperty("tuple_key")).ToList();
        keys.Select(k => $"{k.GetProperty("user").GetString()} {k.GetProperty("relation").GetString()} {k.GetProperty("object").GetString()}")
            .ShouldBe(["role:viewer#assignee granted action:article.read", "role:viewer#assignee granted action:article.list"], ignoreOrder: true);
        fga.Requests.ShouldAllBe(r => r.Body == null || !r.Body.Value.GetRawText().Contains("carol", StringComparison.Ordinal));
    }

    [Theory]
    [InlineData(new[] { "viewer" }, "permit[Products: Discontinued Eq [false]]")]
    [InlineData(new[] { "viewer", "buyer" }, "permit[Products: or(UnitsInStock Ne [0], Discontinued Eq [false])]")]
    [InlineData(new[] { "viewer", "sales" }, "permit[]")]
    [InlineData(new[] { "sales" }, "permit[]")]
    public async Task Row_constraints_follow_the_reference_semantics(string[] roles, string expected)
    {
        var (pdp, _) = Create(Demo());

        DecisionText.Of(await pdp.CheckAsync(Request(roles, "article:list", Name), TestContext.Current.CancellationToken)).ShouldBe(expected);
    }

    [Fact]
    public async Task Several_filters_of_one_role_are_combined_with_and()
    {
        var (pdp, _) = Create(Demo());

        var decisions = await pdp.CheckBatchAsync(
            [Request(["hr_multi"], "employee:list"), Request(["hr_multi", "hr_de"], "employee:list")],
            TestContext.Current.CancellationToken);

        decisions.Select(DecisionText.Of).ShouldBe([
            "permit[Employees: and(Title Eq [\"Sales Representative\"], Country Eq [\"UK\"])]",
            "permit[Employees: or(Country In [\"Germany\", \"Austria\"], and(Title Eq [\"Sales Representative\"], Country Eq [\"UK\"]))]",
        ]);
    }

    [Fact]
    public async Task Non_granting_roles_neither_add_nor_lift_constraints()
    {
        var (pdp, fga) = Create(Demo());

        // hr_uk does not grant article:list, so its Employees filter is not even looked up.
        DecisionText.Of(await pdp.CheckAsync(Request(["viewer", "hr_uk"], "article:list"), TestContext.Current.CancellationToken))
            .ShouldBe("permit[Products: Discontinued Eq [false]]");
        fga.Requests.Where(r => r.PathAndQuery.EndsWith("/list-objects", StringComparison.Ordinal))
            .Select(r => r.Body!.Value.GetProperty("user").GetString()).ShouldBe(["role:viewer#assignee"]);
    }

    [Fact]
    public async Task Attributes_need_a_granting_role_each()
    {
        var (pdp, _) = Create(Demo());

        var decisions = await pdp.CheckBatchAsync(
            [Request(["viewer"], "article:list", Name, Price), Request(["viewer", "sales"], "article:list", Name, Price), Request(["viewer"], "price:list")],
            TestContext.Current.CancellationToken);

        decisions.Select(DecisionText.Of).ShouldBe(["deny(attribute_denied)[Products.UnitPrice]", "permit[]", "deny(action_denied)[]"]);
    }

    [Fact]
    public async Task Names_openfga_cannot_store_grant_nothing()
    {
        var fga = Demo();
        fga.Tuples.Add(("role:a.b#assignee", "granted", "action:article.list"));
        var (pdp, _) = Create(fga);

        var decisions = await pdp.CheckBatchAsync(
            [Request(["a.b"], "article:list"), Request(["viewer"], "article.list"), Request(["viewer"], "article:list", Price with { RequiredAction = "price read" })],
            TestContext.Current.CancellationToken);

        decisions.Select(DecisionText.Of).ShouldBe(["deny(action_denied)[]", "deny(action_denied)[]", "deny(attribute_denied)[Products.UnitPrice]"]);
    }

    [Fact]
    public async Task Batch_checks_are_deduplicated_and_chunked()
    {
        var (pdp, fga) = Create(Demo(), o => o.MaxChecksPerBatch = 2);

        var decisions = await pdp.CheckBatchAsync(
            [Request(["viewer", "sales"], "article:list"), Request(["viewer", "sales"], "article:list"), Request(["viewer", "sales"], "price:read")],
            TestContext.Current.CancellationToken);

        decisions.Select(DecisionText.Of).ShouldBe(["permit[]", "permit[]", "permit[]"]);
        var batches = fga.Requests.Where(r => r.PathAndQuery.EndsWith("/batch-check", StringComparison.Ordinal)).ToList();
        batches.Sum(b => b.Body!.Value.GetProperty("checks").GetArrayLength()).ShouldBe(4);
        batches.Count.ShouldBe(2);
    }

    [Fact]
    public async Task Failed_checks_make_only_the_affected_decisions_indeterminate()
    {
        var fga = Demo();
        fga.FailingObjects.Add("action:price.read");
        var (pdp, _) = Create(fga);

        var decisions = await pdp.CheckBatchAsync([Request(["sales"], "article:list"), Request(["sales"], "article:list", Price)], TestContext.Current.CancellationToken);

        decisions.Select(DecisionText.Of).ShouldBe(["permit[]", "indeterminate(pdp_check_failed)"]);
    }

    [Fact]
    public async Task Unknown_row_filter_ids_are_indeterminate()
    {
        var fga = Demo();
        fga.Tuples.Add(("role:viewer#assignee", "applies_to", "row_filter:unknown"));
        var (pdp, _) = Create(fga);

        DecisionText.Of(await pdp.CheckAsync(Request(["viewer"], "article:list"), TestContext.Current.CancellationToken)).ShouldBe("indeterminate(pdp_invalid_row_filter)");
    }

    [Theory]
    [InlineData(HttpStatusCode.InternalServerError, "pdp_status_500")]
    [InlineData(HttpStatusCode.Unauthorized, "pdp_status_401")]
    public async Task Unavailable_openfga_is_indeterminate(HttpStatusCode status, string error)
    {
        var fga = Demo();
        fga.Status = status;
        var (pdp, _) = Create(fga);

        DecisionText.Of(await pdp.CheckAsync(Request(["viewer"], "article:list"), TestContext.Current.CancellationToken)).ShouldBe($"indeterminate({error})");
        await Should.ThrowAsync<OpenFgaUnavailableException>(() => pdp.GetPolicyVersionAsync(TestContext.Current.CancellationToken).AsTask());
    }

    [Fact]
    public async Task Store_must_exist_once_and_have_a_model()
    {
        var missing = Demo();
        missing.StoreNames.Clear();
        var ambiguous = Demo();
        ambiguous.StoreNames.Add("mcp-auth-gateway");
        var empty = Demo();
        empty.LatestModel = null;

        foreach (var (fga, error) in new[] { (missing, "openfga_store_not_found"), (ambiguous, "openfga_store_ambiguous"), (empty, "openfga_model_not_found") })
        {
            DecisionText.Of(await Create(fga).Pdp.CheckAsync(Request(["viewer"], "article:list"), TestContext.Current.CancellationToken)).ShouldBe($"indeterminate({error})");
        }
    }

    [Fact]
    public async Task Policy_version_names_store_and_model_and_follows_the_latest_model()
    {
        var time = new FakeTimeProvider();
        var fga = Demo();
        var (pdp, _) = Create(fga, time: time);

        (await pdp.GetPolicyVersionAsync(TestContext.Current.CancellationToken)).ShouldBe($"openfga:{FakeOpenFga.StoreId}/{FakeOpenFga.ModelId}");
        fga.LatestModel = "01NEWMODEL";
        (await pdp.GetPolicyVersionAsync(TestContext.Current.CancellationToken)).ShouldBe($"openfga:{FakeOpenFga.StoreId}/{FakeOpenFga.ModelId}");
        time.Advance(TimeSpan.FromSeconds(6));
        (await pdp.GetPolicyVersionAsync(TestContext.Current.CancellationToken)).ShouldBe($"openfga:{FakeOpenFga.StoreId}/01NEWMODEL");
    }

    [Fact]
    public async Task Pinned_store_and_model_are_used_without_lookups()
    {
        var (pdp, fga) = Create(Demo(), o =>
        {
            o.StoreId = FakeOpenFga.StoreId;
            o.StoreName = null;
            o.AuthorizationModelId = "01PINNED";
            o.Consistency = "HIGHER_CONSISTENCY";
        });

        await pdp.CheckAsync(Request(["viewer"], "article:list"), TestContext.Current.CancellationToken);

        fga.Requests.ShouldAllBe(r => r.Method == HttpMethod.Post);
        fga.Requests.ShouldAllBe(r => r.Body!.Value.GetProperty("authorization_model_id").GetString() == "01PINNED");
        fga.Requests.ShouldAllBe(r => r.Body!.Value.GetProperty("consistency").GetString() == "HIGHER_CONSISTENCY");
    }

    [Fact]
    public async Task Subject_without_roles_is_denied_without_calling_checks()
    {
        var (pdp, fga) = Create(Demo());

        DecisionText.Of(await pdp.CheckAsync(Request([], "article:list"), TestContext.Current.CancellationToken)).ShouldBe("deny(action_denied)[]");
        fga.Requests.ShouldNotContain(r => r.PathAndQuery.EndsWith("/batch-check", StringComparison.Ordinal));
        (await pdp.CheckBatchAsync([], TestContext.Current.CancellationToken)).ShouldBeEmpty();
    }

    [Fact]
    public void Configuration_is_validated()
    {
        var http = new HttpClient(Demo().Server);
        Should.Throw<InvalidOperationException>(() => new OpenFgaDecisionPoint(http, new OpenFgaDecisionPointOptions { StoreName = "s" }, OpenFgaRowFilters.Empty));
        Should.Throw<InvalidOperationException>(() => new OpenFgaDecisionPoint(http, new OpenFgaDecisionPointOptions { ApiUrl = new Uri("http://fga.test/") }, OpenFgaRowFilters.Empty));
        Should.Throw<ArgumentOutOfRangeException>(() => new OpenFgaDecisionPoint(http, new OpenFgaDecisionPointOptions { ApiUrl = new Uri("http://fga.test/"), StoreId = "s", MaxChecksPerBatch = 0 }, OpenFgaRowFilters.Empty));
    }

    [Theory]
    [InlineData("""{ "rowFilters": { "x": { "entity": "Products", "predicate": { "property": "Nope", "eq": 1 } } } }""", "unknown constraint target 'Products.Nope'")]
    [InlineData("""{ "rowFilters": { "a.b": { "entity": "Products", "predicate": { "property": "Discontinued", "eq": false } } } }""", "cannot be stored in OpenFGA")]
    [InlineData("""{ "rowFilters": { "x": { "entity": "Products", "predicate": { "property": "Discontinued", "gt": 1 } } } }""", "predicate is missing or malformed")]
    [InlineData("""{ "rowFilters": { "x": { "entity": "", "predicate": { "property": "Discontinued", "eq": false } } } }""", "entity must be a non-empty string")]
    [InlineData("""{ "rowFilters": { "x": { "entity": "Products", "predicate": { "property": "Discontinued", "eq": false }, "extra": 1 } } }""", "unknown member 'extra'")]
    [InlineData("""{ "rowFilters": { "x": 1 } }""", "must be an object")]
    [InlineData("""{ "rowFilters": {}, "roles": {} }""", "Unknown member 'roles'")]
    [InlineData("""{ "filters": {} }""", "'rowFilters' object")]
    [InlineData("""not json""", "not valid JSON")]
    public void Invalid_row_filter_files_fail_the_load(string json, string message)
    {
        var ex = Should.Throw<InvalidDataException>(() => OpenFgaRowFilters.Parse(Encoding.UTF8.GetBytes(json), (entity, property) => property is "Discontinued"));

        ex.Message.ShouldContain(message);
    }

    [Fact]
    public void Missing_row_filter_file_fails_the_load()
    {
        Should.Throw<InvalidDataException>(() => OpenFgaRowFilters.Load(Path.Combine(AppContext.BaseDirectory, "missing.json")));
    }

    [Fact]
    public void Demo_row_filter_file_is_valid()
    {
        var filters = OpenFgaRowFilters.Load(Path.Combine(AppContext.BaseDirectory, "policies", "openfga", "row-filters.json"));

        filters.Filters.Keys.ShouldBe(["employees_uk", "products_active"], ignoreOrder: true);
    }

    internal static AuthorizationRequest Request(string[] roles, string action, params AttributeRef[] attributes) => new(
        new Subject("https://idp.test/", "carol", null, "mcp-client", new HashSet<string> { "mcp:tools" }, roles.ToHashSet()),
        action,
        new ResourceRef("Products", null, null),
        attributes,
        new Dictionary<string, string>());

    internal static (OpenFgaDecisionPoint Pdp, FakeOpenFga Fga) Create(FakeOpenFga fga, Action<OpenFgaDecisionPointOptions>? configure = null, TimeProvider? time = null)
    {
        var options = new OpenFgaDecisionPointOptions { ApiUrl = new Uri("http://fga.test"), StoreName = "mcp-auth-gateway" };
        configure?.Invoke(options);
        return (new OpenFgaDecisionPoint(new HttpClient(fga.Server), options, OpenFgaRowFilters.Parse(Encoding.UTF8.GetBytes(RowFiltersJson)), time), fga);
    }
}
