using System.Collections.Generic;
using System.Threading.Tasks;
using McpAuthGateway.Core.Identity;
using McpAuthGateway.IdentityAdapters.Keycloak;
using Shouldly;
using Xunit;

namespace McpAuthGateway.IdentityAdapters.Tests;

public sealed class KeycloakIdentityProfileTests : IdentityProviderProfileContract
{
    protected override string Issuer => "http://localhost:8180/realms/mcp";

    protected override string ForeignIssuer => "https://tenant.eu.auth0.com/";

    protected override IIdentityProviderProfile CreateProfile(IdentityProviderOptions options) => new KeycloakIdentityProfile(options, Audience);

    protected override string NativeToken(string subject, IEnumerable<string> roles, string scope) =>
        TokenIssuer.CreateKeycloakToken(Audience, subject, Client, roles, scope);

    protected override string ForeignShapedToken(string subject, IEnumerable<string> roles) =>
        TokenIssuer.CreateAuth0Token(Audience, subject, Client, roles);

    protected override string ExpectedSubjectId(string subject) => subject;

    [Theory]
    [InlineData("Bearer", true)]
    [InlineData("ID", false)]
    [InlineData("Refresh", false)]
    [InlineData("bearer", false)]
    [InlineData("", false)]
    public async Task OnlyBearerTokens_AreAccessTokens(string tokenType, bool expected)
    {
        var token = TokenIssuer.CreateKeycloakToken(Audience, "alice", Client, ["hr"], tokenType: tokenType);

        Profile.IsAccessToken(await PrincipalAsync(token)).ShouldBe(expected);
    }

    [Fact]
    public async Task BuiltInRoles_AreDropped()
    {
        var subject = Profile.MapToSubject(await PrincipalAsync(NativeToken("alice", ["uma_authorization", "viewer"], "mcp:tools")));

        subject.Roles.ShouldBe(["viewer"]);
    }

    [Fact]
    public async Task ClientRoles_AreAddedWhenConfigured()
    {
        var options = Options();
        options.ClientRolesFrom = "mcp-gateway";
        var token = TokenIssuer.CreateToken(Audience, new Dictionary<string, object>
        {
            ["sub"] = "alice",
            ["azp"] = Client,
            ["realm_access"] = new Dictionary<string, object> { ["roles"] = new[] { "hr" } },
            ["resource_access"] = new Dictionary<string, object>
            {
                ["mcp-gateway"] = new Dictionary<string, object> { ["roles"] = new[] { "auditor" } },
                ["other-client"] = new Dictionary<string, object> { ["roles"] = new[] { "admin" } },
            },
        });

        var subject = new KeycloakIdentityProfile(options, Audience).MapToSubject(await PrincipalAsync(token));

        subject.Roles.ShouldBe(["hr", "auditor"], ignoreOrder: true);
    }

    [Fact]
    public async Task ClientRoles_AreIgnoredByDefault()
    {
        var token = TokenIssuer.CreateToken(Audience, new Dictionary<string, object>
        {
            ["sub"] = "alice",
            ["azp"] = Client,
            ["resource_access"] = new Dictionary<string, object>
            {
                ["mcp-gateway"] = new Dictionary<string, object> { ["roles"] = new[] { "auditor" } },
            },
        });

        Profile.MapToSubject(await PrincipalAsync(token)).Roles.ShouldBeEmpty();
    }

    [Fact]
    public void MalformedRealmAccess_Throws()
    {
        var principal = new System.Security.Claims.ClaimsPrincipal(new System.Security.Claims.ClaimsIdentity(
        [
            new System.Security.Claims.Claim("iss", Issuer),
            new System.Security.Claims.Claim("sub", "alice"),
            new System.Security.Claims.Claim("azp", Client),
            new System.Security.Claims.Claim("realm_access", "{not json", "JSON"),
        ], "test"));

        Should.Throw<SubjectMappingException>(() => Profile.MapToSubject(principal));
    }
}
