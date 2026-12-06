using System;
using System.Collections.Generic;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Threading.Tasks;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;

namespace McpAuthGateway.TestKit.Identity;

/// <summary>Issues signed JWTs for tests with an in-memory RSA key, in the claim shapes of Keycloak and Auth0.</summary>
public sealed class TestTokenIssuer : IDisposable
{
    private readonly RSA _rsa = RSA.Create(2048);

    public TestTokenIssuer(string issuer)
    {
        Issuer = issuer;
        Key = new RsaSecurityKey(_rsa) { KeyId = Guid.NewGuid().ToString("N") };
    }

    public string Issuer { get; }

    public RsaSecurityKey Key { get; }

    /// <summary>Creates a token. <paramref name="claims"/> may contain nested objects and arrays.</summary>
    public string CreateToken(
        string audience,
        IDictionary<string, object> claims,
        TimeSpan? lifetime = null,
        string? issuerOverride = null,
        SecurityKey? signingKeyOverride = null,
        string? headerType = null)
    {
        var now = DateTime.UtcNow;
        var expires = now + (lifetime ?? TimeSpan.FromMinutes(5));
        var notBefore = expires < now ? expires - TimeSpan.FromMinutes(10) : now.AddSeconds(-5);
        var descriptor = new SecurityTokenDescriptor
        {
            Issuer = issuerOverride ?? Issuer,
            Audience = audience,
            IssuedAt = notBefore,
            NotBefore = notBefore,
            Expires = expires,
            Claims = claims,
            SigningCredentials = new SigningCredentials(signingKeyOverride ?? Key, SecurityAlgorithms.RsaSha256),
            TokenType = headerType,
        };
        return new JsonWebTokenHandler { SetDefaultTimesOnTokenCreation = false }.CreateToken(descriptor);
    }

    /// <summary>
    /// Keycloak shape: UUID-like <c>sub</c>, roles under <c>realm_access.roles</c>, token type in the <c>typ</c> claim
    /// (<c>Bearer</c> for access tokens, <c>ID</c> for ID tokens).
    /// </summary>
    public string CreateKeycloakToken(string audience, string subject, string clientId, IEnumerable<string> roles, string scope = "openid profile email mcp:tools", TimeSpan? lifetime = null, string tokenType = "Bearer") =>
        CreateToken(audience, new Dictionary<string, object>
        {
            ["typ"] = tokenType,
            ["sub"] = subject,
            ["azp"] = clientId,
            ["scope"] = scope,
            ["preferred_username"] = subject,
            ["realm_access"] = new Dictionary<string, object> { ["roles"] = new List<string>(roles) { "default-roles-mcp", "offline_access" } },
        }, lifetime);

    /// <summary>Auth0 shape: <c>auth0|…</c> subject, RBAC permissions and a namespaced roles claim.</summary>
    public string CreateAuth0Token(string audience, string subject, string clientId, IEnumerable<string> roles, string rolesClaim = "https://mcp-gateway.example.com/roles", string scope = "openid profile", TimeSpan? lifetime = null)
    {
        var roleList = new List<string>(roles);
        return CreateToken(audience, new Dictionary<string, object>
        {
            ["sub"] = "auth0|" + subject,
            ["azp"] = clientId,
            ["scope"] = scope,
            ["permissions"] = roleList,
            [rolesClaim] = roleList,
        }, lifetime);
    }

    /// <summary>
    /// Validates a token against this issuer's key exactly like the gateway does (no inbound claim mapping)
    /// and returns the principal, so profile tests see real claim shapes.
    /// </summary>
    public async Task<ClaimsPrincipal> ToPrincipalAsync(string token, string audience)
    {
        var result = await new JsonWebTokenHandler().ValidateTokenAsync(token, new TokenValidationParameters
        {
            ValidIssuer = Issuer,
            ValidAudience = audience,
            IssuerSigningKey = Key,
        }).ConfigureAwait(false);
        return result.IsValid
            ? new ClaimsPrincipal(result.ClaimsIdentity)
            : throw new InvalidOperationException("Test token is invalid.", result.Exception);
    }

    public void Dispose() => _rsa.Dispose();
}
