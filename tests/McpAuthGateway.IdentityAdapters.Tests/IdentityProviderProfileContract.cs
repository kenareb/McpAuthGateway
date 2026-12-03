using System;
using System.Collections.Generic;
using System.Security.Claims;
using System.Threading.Tasks;
using McpAuthGateway.Core.Identity;
using McpAuthGateway.TestKit.Identity;
using Shouldly;
using Xunit;

namespace McpAuthGateway.IdentityAdapters.Tests;

/// <summary>Contract every <see cref="IIdentityProviderProfile"/> must fulfil, exercised with tokens in the IdP's native shape.</summary>
public abstract class IdentityProviderProfileContract : IDisposable
{
    protected const string Audience = "https://mcp-gateway.test/mcp";
    protected const string Client = "mcp-client";

    protected abstract string Issuer { get; }

    /// <summary>Issuer of the other IdP family, used for mix-up checks.</summary>
    protected abstract string ForeignIssuer { get; }

    protected TestTokenIssuer TokenIssuer => field ??= new TestTokenIssuer(Issuer);

    protected abstract IIdentityProviderProfile CreateProfile(IdentityProviderOptions options);

    /// <summary>Token in the IdP's native shape carrying <paramref name="roles"/>.</summary>
    protected abstract string NativeToken(string subject, IEnumerable<string> roles, string scope);

    /// <summary>Token in the other IdP's shape (same issuer and key), whose roles must not be picked up.</summary>
    protected abstract string ForeignShapedToken(string subject, IEnumerable<string> roles);

    /// <summary>The <c>sub</c> value the IdP produces for <paramref name="subject"/>.</summary>
    protected abstract string ExpectedSubjectId(string subject);

    protected virtual IdentityProviderOptions Options() => new() { Name = "idp", Type = "contract", Issuer = Issuer };

    protected IIdentityProviderProfile Profile => field ??= CreateProfile(Options());

    [Fact]
    public void Matches_OwnIssuerExactly()
    {
        Profile.Matches(Issuer).ShouldBeTrue();
    }

    [Fact]
    public void DoesNotMatch_ForeignOrSimilarIssuers()
    {
        Profile.Matches(ForeignIssuer).ShouldBeFalse();
        Profile.Matches(Issuer.ToUpperInvariant()).ShouldBeFalse();
        Profile.Matches(Issuer.EndsWith('/') ? Issuer.TrimEnd('/') : Issuer + "/").ShouldBeFalse();
        Profile.Matches(Issuer + "x").ShouldBeFalse();
        Profile.Matches(string.Empty).ShouldBeFalse();
    }

    [Fact]
    public void ValidationHints_CarryIssuerAndAudience()
    {
        Profile.Validation.Issuer.ShouldBe(Issuer);
        Profile.Validation.ValidAudiences.ShouldBe([Audience]);
    }

    [Fact]
    public async Task MapsNativeToken()
    {
        var principal = await PrincipalAsync(NativeToken("alice", ["hr"], "openid mcp:tools"));

        var subject = Profile.MapToSubject(principal);

        subject.Issuer.ShouldBe(Issuer);
        subject.SubjectId.ShouldBe(ExpectedSubjectId("alice"));
        subject.ClientId.ShouldBe(Client);
        subject.Scopes.ShouldBe(["openid", "mcp:tools"], ignoreOrder: true);
        subject.Roles.ShouldBe(["hr"]);
        subject.TenantId.ShouldBeNull();
    }

    [Fact]
    public async Task MapsSeveralRoles()
    {
        var principal = await PrincipalAsync(NativeToken("dave", ["hr", "hr_uk"], "mcp:tools"));

        Profile.MapToSubject(principal).Roles.ShouldBe(["hr", "hr_uk"], ignoreOrder: true);
    }

    [Fact]
    public async Task NoRoles_YieldsEmptySet()
    {
        var principal = await PrincipalAsync(NativeToken("eve", [], "mcp:tools"));

        Profile.MapToSubject(principal).Roles.ShouldBeEmpty();
    }

    [Fact]
    public async Task MixUp_RolesInForeignShape_AreIgnored()
    {
        var principal = await PrincipalAsync(ForeignShapedToken("mallory", ["hr"]));

        Profile.MapToSubject(principal).Roles.ShouldNotContain("hr");
    }

    [Fact]
    public void MixUp_PrincipalOfForeignIssuer_IsRejected()
    {
        var principal = Principal(("iss", ForeignIssuer), ("sub", "alice"), ("azp", Client));

        Should.Throw<SubjectMappingException>(() => Profile.MapToSubject(principal));
    }

    [Theory]
    [InlineData("sub")]
    [InlineData("iss")]
    public void MissingMandatoryClaim_Throws(string missing)
    {
        var claims = new List<(string, string)> { ("iss", Issuer), ("sub", "alice"), ("azp", Client) };
        claims.RemoveAll(c => c.Item1 == missing);

        Should.Throw<SubjectMappingException>(() => Profile.MapToSubject(Principal([.. claims])));
    }

    [Fact]
    public void MissingClientId_Throws()
    {
        Should.Throw<SubjectMappingException>(() => Profile.MapToSubject(Principal(("iss", Issuer), ("sub", "alice"))));
    }

    [Fact]
    public void ClientIdClaim_IsFallbackForAzp()
    {
        var subject = Profile.MapToSubject(Principal(("iss", Issuer), ("sub", "svc"), ("client_id", "machine")));

        subject.ClientId.ShouldBe("machine");
    }

    [Fact]
    public void TenantClaim_IsMappedWhenConfigured()
    {
        var options = Options();
        options.TenantClaim = "org_id";
        var profile = CreateProfile(options);

        var subject = profile.MapToSubject(Principal(("iss", Issuer), ("sub", "alice"), ("azp", Client), ("org_id", "contoso")));

        subject.TenantId.ShouldBe("contoso");
    }

    [Fact]
    public void Constructor_RejectsMissingIssuer()
    {
        var options = Options();
        options.Issuer = " ";

        Should.Throw<ArgumentException>(() => CreateProfile(options));
    }

    public void Dispose()
    {
        TokenIssuer.Dispose();
        GC.SuppressFinalize(this);
    }

    protected Task<ClaimsPrincipal> PrincipalAsync(string token) => TokenIssuer.ToPrincipalAsync(token, Audience);

    protected static ClaimsPrincipal Principal(params (string Type, string Value)[] claims) =>
        new(new ClaimsIdentity(Array.ConvertAll(claims, c => new Claim(c.Type, c.Value)), "test"));
}
