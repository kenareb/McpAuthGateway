using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Threading.Tasks;
using McpAuthGateway.Core.Authorization;
using McpAuthGateway.Host.Mcp;
using McpAuthGateway.IdentityAdapters.Auth0;
using McpAuthGateway.IdentityAdapters.Keycloak;
using McpAuthGateway.TestKit;
using ModelContextProtocol.Protocol;
using Shouldly;
using Xunit;

namespace McpAuthGateway.Host.IntegrationTests;

/// <summary>Keycloak (issuer A) and Auth0 (issuer B) side by side with the real provider profiles.</summary>
public sealed class MultiIdpTests : GatewayTestBase
{
    private const string Auth0RolesClaim = "https://mcp-gateway.example.com/roles";
    private static readonly Dictionary<string, object?> Args = new() { ["q"] = "x" };

    public MultiIdpTests()
    {
        Factory.AddProvider(0, "keycloak", KeycloakIdentityProfile.ProfileType, Factory.IssuerA.Issuer);
        Factory.AddProvider(1, "auth0", Auth0IdentityProfile.ProfileType, Factory.IssuerB.Issuer);
        Factory.Settings["Gateway:Identity:Providers:1:RoleClaim"] = Auth0RolesClaim;
        Factory.Pdp.Decide = request => request.Subject.Roles.Contains("hr") ? Permit.Unconstrained : Deny.Because("no_role");
    }

    [Fact]
    public async Task KeycloakToken_IsMappedAndPermitted()
    {
        var token = Factory.IssuerA.CreateKeycloakToken(GatewayFactory.Audience, "a1b2-uuid", "mcp-client", ["hr"]);

        var result = await CallAsync(token);

        result.IsError.ShouldNotBe(true);
        var subject = Connector.Calls.Single().OnBehalfOf;
        subject.SubjectId.ShouldBe("a1b2-uuid");
        subject.Roles.ShouldBe(["hr"]);
    }

    [Fact]
    public async Task Auth0Token_IsMappedAndPermitted()
    {
        var token = Factory.IssuerB.CreateAuth0Token(GatewayFactory.Audience, "alice", "mcp-client", ["hr"], Auth0RolesClaim);

        var result = await CallAsync(token);

        result.IsError.ShouldNotBe(true);
        Connector.Calls.Single().OnBehalfOf.SubjectId.ShouldBe("auth0|alice");
    }

    [Fact]
    public async Task KeycloakShapedToken_FromAuth0Issuer_GetsNoRoles()
    {
        var token = Factory.IssuerB.CreateKeycloakToken(GatewayFactory.Audience, "alice", "mcp-client", ["hr"]);

        var result = await CallAsync(token);

        result.Content.OfType<TextContentBlock>().Single().Text.ShouldBe(McpResultMapper.UnavailableMessage);
        Connector.Calls.ShouldBeEmpty();
    }

    // A Keycloak ID token whose audience is the gateway (client ID = canonical URI, as for token exchange) passes the
    // audience check; only the typ claim tells it apart from an access token.
    [Theory]
    [InlineData("ID")]
    [InlineData("Refresh")]
    [InlineData("")]
    public async Task KeycloakTokenThatIsNoAccessToken_Returns401(string tokenType)
    {
        var token = Factory.IssuerA.CreateKeycloakToken(GatewayFactory.Audience, "alice", "mcp-client", ["hr"], tokenType: tokenType);

        using var response = await PostAsync(token);

        response.StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
        Connector.Calls.ShouldBeEmpty();
    }

    [Fact]
    public async Task Auth0Token_WithoutTypClaim_IsStillAccepted()
    {
        var token = Factory.IssuerB.CreateAuth0Token(GatewayFactory.Audience, "alice", "mcp-client", ["hr"], Auth0RolesClaim);

        using var response = await PostAsync(token);

        response.StatusCode.ShouldNotBe(HttpStatusCode.Unauthorized);
    }

    [Fact]
    public async Task MixUp_KeycloakIssuerSignedWithAuth0Key_Returns401()
    {
        var forged = Factory.IssuerB.CreateToken(
            GatewayFactory.Audience,
            new Dictionary<string, object>
            {
                ["sub"] = "alice",
                ["azp"] = "mcp-client",
                ["realm_access"] = new Dictionary<string, object> { ["roles"] = new[] { "hr" } },
            },
            issuerOverride: Factory.IssuerA.Issuer);

        using var response = await PostAsync(forged);

        response.StatusCode.ShouldBe(HttpStatusCode.Unauthorized);
    }

    private async Task<HttpResponseMessage> PostAsync(string token)
    {
        using var http = Factory.CreateClient();
        using var request = new HttpRequestMessage(HttpMethod.Post, new System.Uri("/mcp", System.UriKind.Relative))
        {
            Content = new StringContent("{}", System.Text.Encoding.UTF8, "application/json"),
        };
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        return await http.SendAsync(request, TestContext.Current.CancellationToken);
    }

    private async Task<CallToolResult> CallAsync(string token)
    {
        await using var client = await Factory.CreateMcpClientAsync(token);
        return await client.CallToolAsync("products_read", Args, cancellationToken: TestContext.Current.CancellationToken);
    }
}
