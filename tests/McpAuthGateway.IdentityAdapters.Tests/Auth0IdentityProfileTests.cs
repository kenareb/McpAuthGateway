using System.Collections.Generic;
using System.Threading.Tasks;
using McpAuthGateway.Core.Identity;
using McpAuthGateway.IdentityAdapters.Auth0;
using Shouldly;
using Xunit;

namespace McpAuthGateway.IdentityAdapters.Tests;

public sealed class Auth0IdentityProfileTests : IdentityProviderProfileContract
{
    private const string RolesClaim = "https://mcp-gateway.example.com/roles";

    protected override string Issuer => "https://tenant.eu.auth0.com/";

    protected override string ForeignIssuer => "http://localhost:8180/realms/mcp";

    protected override IdentityProviderOptions Options()
    {
        var options = base.Options();
        options.RoleClaim = RolesClaim;
        return options;
    }

    protected override IIdentityProviderProfile CreateProfile(IdentityProviderOptions options) => new Auth0IdentityProfile(options, Audience);

    protected override string NativeToken(string subject, IEnumerable<string> roles, string scope) =>
        TokenIssuer.CreateAuth0Token(Audience, subject, Client, roles, RolesClaim, scope);

    protected override string ForeignShapedToken(string subject, IEnumerable<string> roles) =>
        TokenIssuer.CreateKeycloakToken(Audience, subject, Client, roles);

    protected override string ExpectedSubjectId(string subject) => "auth0|" + subject;

    [Fact]
    public async Task NamespacedRolesOnly_AreMapped()
    {
        var token = TokenIssuer.CreateToken(Audience, new Dictionary<string, object>
        {
            ["sub"] = "auth0|alice",
            ["azp"] = Client,
            [RolesClaim] = new[] { "sales" },
        });

        Profile.MapToSubject(await PrincipalAsync(token)).Roles.ShouldBe(["sales"]);
    }

    [Fact]
    public async Task PermissionsOnly_AreMapped()
    {
        var profile = new Auth0IdentityProfile(base.Options(), Audience);
        var token = TokenIssuer.CreateToken(Audience, new Dictionary<string, object>
        {
            ["sub"] = "auth0|alice",
            ["azp"] = Client,
            ["permissions"] = new[] { "viewer" },
            [RolesClaim] = new[] { "hr" },
        });

        profile.MapToSubject(await PrincipalAsync(token)).Roles.ShouldBe(["viewer"]);
    }

    [Fact]
    public async Task SingleRoleInNamespacedClaim_IsMapped()
    {
        var token = TokenIssuer.CreateToken(Audience, new Dictionary<string, object>
        {
            ["sub"] = "auth0|alice",
            ["azp"] = Client,
            [RolesClaim] = "hr",
        });

        Profile.MapToSubject(await PrincipalAsync(token)).Roles.ShouldBe(["hr"]);
    }

    [Fact]
    public async Task ClientCredentialsToken_MapsMachineSubject()
    {
        var token = TokenIssuer.CreateToken(Audience, new Dictionary<string, object>
        {
            ["sub"] = "abc123@clients",
            ["azp"] = "abc123",
            ["gty"] = "client-credentials",
            ["scope"] = "mcp:tools",
        });

        var subject = Profile.MapToSubject(await PrincipalAsync(token));

        subject.SubjectId.ShouldBe("abc123@clients");
        subject.ClientId.ShouldBe("abc123");
        subject.Roles.ShouldBeEmpty();
    }
}
