using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net.Http;
using System.Threading.Tasks;
using McpAuthGateway.AuthAdapters.InMemory;
using McpAuthGateway.AuthAdapters.Opa;
using McpAuthGateway.AuthAdapters.OpenFga;
using McpAuthGateway.Core.Authorization;
using McpAuthGateway.Core.Identity;
using Shouldly;
using Xunit;

namespace McpAuthGateway.AuthAdapters.Tests;

/// <summary>
/// Real OPA and OpenFGA servers with the demo policies (<c>docker compose --profile pdp up -d</c>). Run only when
/// <c>MCPGW_OPA_URL</c> (e.g. <c>http://localhost:8181/</c>) or <c>MCPGW_OPENFGA_URL</c> (e.g.
/// <c>http://localhost:8081/</c>, store <c>mcp-auth-gateway</c>) is set.
/// </summary>
internal static class PdpEngines
{
    public const string OpaVariable = "MCPGW_OPA_URL";
    public const string OpenFgaVariable = "MCPGW_OPENFGA_URL";

    public static IAuthorizationDecisionPoint Create(string engine) => engine switch
    {
        "Opa" => new OpaDecisionPoint(new HttpClient(), new OpaDecisionPointOptions { BaseUrl = Url(OpaVariable) }),
        "OpenFga" => new OpenFgaDecisionPoint(
            new HttpClient(),
            new OpenFgaDecisionPointOptions { ApiUrl = Url(OpenFgaVariable), StoreName = "mcp-auth-gateway", Consistency = "HIGHER_CONSISTENCY" },
            OpenFgaRowFilters.Load(PolicyFile("openfga", "row-filters.json"))),
        _ => throw new ArgumentOutOfRangeException(nameof(engine)),
    };

    public static string PolicyFile(params string[] parts) => Path.Combine([AppContext.BaseDirectory, "policies", .. parts]);

    private static Uri Url(string variable)
    {
        var value = Environment.GetEnvironmentVariable(variable);
        Assert.SkipWhen(string.IsNullOrWhiteSpace(value), $"{variable} is not set.");
        return new Uri(value!);
    }
}

[Trait("Category", "External")]
public sealed class OpaExternalContractTests : DecisionPointContract
{
    protected override string PermittedAction => "article:list";

    protected override Subject PermittedSubject { get; } = Subject("carol", "viewer");

    protected override IAuthorizationDecisionPoint CreatePdp() => PdpEngines.Create("Opa");
}

[Trait("Category", "External")]
public sealed class OpenFgaExternalContractTests : DecisionPointContract
{
    protected override string PermittedAction => "article:list";

    protected override Subject PermittedSubject { get; } = Subject("carol", "viewer");

    protected override IAuthorizationDecisionPoint CreatePdp() => PdpEngines.Create("OpenFga");
}

/// <summary>
/// The OPA and OpenFGA versions of the demo policy decide exactly like the InMemory reference PDP: same decision,
/// reason, denied attributes and row constraints for every combination of demo roles, actions and attribute actions.
/// </summary>
[Trait("Category", "External")]
public sealed class PdpParityExternalTests
{
    [Theory]
    [InlineData("Opa")]
    [InlineData("OpenFga")]
    public async Task Engine_decides_like_the_reference_pdp(string engine)
    {
        var engineUnderTest = PdpEngines.Create(engine);
        var reference = new InMemoryDecisionPoint(InMemoryPolicy.Load(PdpEngines.PolicyFile("demo-policy.json")));
        var requests = Matrix();

        var expected = await reference.CheckBatchAsync(requests, TestContext.Current.CancellationToken);
        var actual = await engineUnderTest.CheckBatchAsync(requests, TestContext.Current.CancellationToken);

        actual.Count.ShouldBe(expected.Count);
        var mismatches = requests
            .Select((r, i) => (Request: r, Expected: DecisionText.Of(expected[i]), Actual: DecisionText.Of(actual[i])))
            .Where(x => x.Expected != x.Actual)
            .Select(x => $"[{string.Join(",", x.Request.Subject.Roles)}] {x.Request.Action} {string.Join(",", x.Request.Attributes.Select(a => a.RequiredAction))}: expected {x.Expected}, got {x.Actual}")
            .ToList();
        mismatches.ShouldBeEmpty();
        expected.Count(d => d is Permit { Constraints.Count: > 0 }).ShouldBeGreaterThan(0);
        (await engineUnderTest.GetPolicyVersionAsync(TestContext.Current.CancellationToken)).ShouldNotBeNullOrWhiteSpace();
    }

    /// <summary>No role, an unknown role, every demo role and every pair; every action; no, one or two attribute actions.</summary>
    private static List<AuthorizationRequest> Matrix()
    {
        var policy = InMemoryPolicy.Load(PdpEngines.PolicyFile("demo-policy.json"));
        var roles = policy.Roles.Keys.Order(StringComparer.Ordinal).ToList();
        List<string[]> roleSets = [[], ["admin"]];
        roleSets.AddRange(roles.Select(r => new[] { r }));
        roleSets.AddRange(roles.SelectMany((a, i) => roles.Skip(i + 1).Select(b => new[] { a, b })));
        var actions = policy.Roles.Values.SelectMany(r => r.Actions).Append("unknown:action").Distinct(StringComparer.Ordinal).Order(StringComparer.Ordinal).ToList();

        var requests = new List<AuthorizationRequest>();
        foreach (var set in roleSets)
        {
            var subject = new Subject("https://idp.test/", "parity", null, "mcp-client", new HashSet<string> { "mcp:tools" }, set.ToHashSet());
            foreach (var action in actions)
            {
                requests.Add(AuthorizationRequest.Coarse(subject, action, "Test"));
                foreach (var attributeAction in actions)
                {
                    requests.Add(AuthorizationRequest.Fine(subject, action, new ResourceRef("Products", null, null), [Attribute("A", attributeAction)]));
                }

                requests.Add(AuthorizationRequest.Fine(subject, action, new ResourceRef("Products", null, null), [Attribute("Name", "article:read"), Attribute("Price", "price:read")]));
            }
        }

        return requests;
    }

    private static AttributeRef Attribute(string property, string action) => new("Products", property, AttributeUsage.Selected, action);
}
