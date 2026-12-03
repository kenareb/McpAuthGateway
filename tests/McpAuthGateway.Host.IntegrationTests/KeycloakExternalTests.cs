using System;
using System.Collections.Generic;
using System.Linq;
using System.Net.Http;
using System.Text.Json;
using System.Threading.Tasks;
using McpAuthGateway.Core.Authorization;
using McpAuthGateway.Core.Connectors;
using McpAuthGateway.IdentityAdapters.Keycloak;
using McpAuthGateway.IdentityAdapters.TokenExchange;
using Microsoft.IdentityModel.JsonWebTokens;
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

    /// <summary>Standard token exchange (V2) with the gateway client; additionally needs <c>MCPGW_GATEWAY_CLIENT_SECRET</c>.</summary>
    [Fact]
    public async Task RealKeycloak_ExchangesTheUserTokenForTheDownstreamAudience()
    {
        var secret = Environment.GetEnvironmentVariable("MCPGW_GATEWAY_CLIENT_SECRET");
        Assert.SkipWhen(string.IsNullOrEmpty(KeycloakUrl) || string.IsNullOrEmpty(DemoPassword) || string.IsNullOrEmpty(secret), "MCPGW_KEYCLOAK_URL / MCPGW_DEMO_PASSWORD / MCPGW_GATEWAY_CLIENT_SECRET not set.");
        var incoming = await PasswordGrantAsync("bob");
        using var http = new HttpClient();
        var client = new Rfc8693TokenExchangeClient(
            () => http,
            new TokenEndpointOptions { TokenEndpoint = $"{KeycloakUrl}/realms/mcp/protocol/openid-connect/token", ClientId = CanonicalUri, ClientSecret = secret },
            TimeProvider.System);

        var exchanged = await client.ExchangeAsync(
            new TokenExchangeRequest(new SecretString(incoming), "northwind-api", new HashSet<string> { "odata.read" }, null),
            TestContext.Current.CancellationToken);

        var original = new JsonWebToken(incoming);
        var token = new JsonWebToken(exchanged.AccessToken.Reveal());
        token.Audiences.ShouldContain("northwind-api");
        token.Subject.ShouldBe(original.Subject);
        token.GetClaim("azp").Value.ShouldBe(CanonicalUri);
        token.GetClaim("scope").Value.Split(' ').ShouldContain("odata.read");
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
