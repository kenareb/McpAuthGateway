using System;
using System.Collections.Generic;
using System.Linq;
using System.Net.Http;
using System.Text.Json;
using System.Threading.Tasks;
using McpAuthGateway.Core.Authorization;
using McpAuthGateway.IdentityAdapters.Keycloak;
using Shouldly;
using Xunit;

namespace McpAuthGateway.Host.IntegrationTests;

/// <summary>
/// End-to-end check against the Keycloak of <c>docker/docker-compose.yml</c> (real tokens, real JWKS).
/// Runs only when <c>MCPGW_KEYCLOAK_URL</c> (e.g. http://localhost:8180) and <c>MCPGW_DEMO_PASSWORD</c> are set.
/// </summary>
[Trait("Category", "External")]
public sealed class KeycloakExternalTests : GatewayTestBase
{
    private const string CanonicalUri = "http://localhost:8080/mcp";
    private static readonly string? KeycloakUrl = Environment.GetEnvironmentVariable("MCPGW_KEYCLOAK_URL");
    private static readonly string? DemoPassword = Environment.GetEnvironmentVariable("MCPGW_DEMO_PASSWORD");

    public KeycloakExternalTests()
    {
        Factory.Settings["Gateway:CanonicalUri"] = CanonicalUri;
        Factory.AddProvider(0, "keycloak", KeycloakIdentityProfile.ProfileType, $"{KeycloakUrl}/realms/mcp");
        Factory.Settings["Gateway:Identity:Providers:0:RequireHttpsMetadata"] = "false";
        Factory.Pdp.Decide = request => request.Subject.Roles.Contains("hr") ? Permit.Unconstrained : Deny.Because("no_role");
    }

    [Theory]
    [InlineData("alice", true)]
    [InlineData("carol", false)]
    public async Task RealKeycloakToken_IsAcceptedAndRolesAreMapped(string user, bool seesTools)
    {
        Assert.SkipWhen(string.IsNullOrEmpty(KeycloakUrl) || string.IsNullOrEmpty(DemoPassword), "MCPGW_KEYCLOAK_URL / MCPGW_DEMO_PASSWORD not set.");
        var ct = TestContext.Current.CancellationToken;
        var token = await PasswordGrantAsync(user);

        await using var client = await Factory.CreateMcpClientAsync(token);
        var tools = await client.ListToolsAsync(cancellationToken: ct);

        (tools.Count > 0).ShouldBe(seesTools);
        var subject = Factory.Pdp.Requests.First().Subject;
        subject.Issuer.ShouldBe($"{KeycloakUrl}/realms/mcp");
        subject.Roles.ShouldNotContain("offline_access");
    }

    private static async Task<string> PasswordGrantAsync(string user)
    {
        using var http = new HttpClient();
        using var form = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["grant_type"] = "password",
            ["client_id"] = "mcp-client",
            ["username"] = user,
            ["password"] = DemoPassword!,
            ["scope"] = "openid",
        });
        using var response = await http.PostAsync(new Uri($"{KeycloakUrl}/realms/mcp/protocol/openid-connect/token"), form, TestContext.Current.CancellationToken);
        response.EnsureSuccessStatusCode();
        using var json = JsonDocument.Parse(await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken));
        return json.RootElement.GetProperty("access_token").GetString()!;
    }
}
