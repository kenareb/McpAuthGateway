using System;
using System.Linq;
using System.Text.Encodings.Web;
using System.Threading.Tasks;
using McpAuthGateway.Host.Configuration;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;
using ModelContextProtocol.AspNetCore.Authentication;
using ModelContextProtocol.Authentication;

namespace McpAuthGateway.Host.Authentication;

/// <summary>
/// Multi-issuer JWT validation: a policy scheme reads the (still unvalidated) <c>iss</c> of the token and forwards
/// to the JwtBearer scheme of that issuer. Each scheme validates its own issuer, keys and audience. Unknown issuers are rejected.
/// </summary>
internal static class GatewayAuthentication
{
    public const string SelectorScheme = "gateway";
    public const string UnknownIssuerScheme = "unknown-issuer";

    public static string SchemeFor(string providerName) => "jwt:" + providerName;

    public static void AddGatewayAuthentication(this IServiceCollection services, GatewayOptions gateway)
    {
        var builder = services.AddAuthentication(o =>
        {
            o.DefaultScheme = SelectorScheme;
            o.DefaultChallengeScheme = McpAuthenticationDefaults.AuthenticationScheme;
        });

        foreach (var provider in gateway.Identity.Providers)
        {
            builder.AddJwtBearer(SchemeFor(provider.Name), o =>
            {
                o.Authority = provider.Issuer;
                if (!string.IsNullOrWhiteSpace(provider.MetadataAddress))
                {
                    o.MetadataAddress = provider.MetadataAddress;
                }

                o.RequireHttpsMetadata = provider.RequireHttpsMetadata;
                o.MapInboundClaims = false;
                o.TokenValidationParameters = new TokenValidationParameters
                {
                    ValidateIssuer = true,
                    ValidIssuer = provider.Issuer,
                    ValidateAudience = true,
                    ValidAudience = provider.Audience ?? gateway.CanonicalUri,
                    ValidateLifetime = true,
                    ValidateIssuerSigningKey = true,
                    ClockSkew = TimeSpan.FromSeconds(30),
                    NameClaimType = "sub",
                    ValidTypes = provider.ValidTypes.Count > 0 ? provider.ValidTypes : null,
                };
                o.Events = new JwtBearerEvents { OnTokenValidated = RejectNonAccessTokens };
            });
        }

        builder.AddScheme<AuthenticationSchemeOptions, UnknownIssuerHandler>(UnknownIssuerScheme, null);

        builder.AddPolicyScheme(SelectorScheme, SelectorScheme, o => o.ForwardDefaultSelector = context => SelectScheme(context, gateway));

        builder.AddMcp(o => o.ResourceMetadata = new ProtectedResourceMetadata
        {
            Resource = gateway.CanonicalUri,
            AuthorizationServers = gateway.Identity.Providers.Select(p => p.Issuer).ToList(),
            ScopesSupported = ["mcp:tools"],
        });
    }

    /// <summary>Signature, issuer, audience and lifetime are valid; the profile of the issuer still has to accept the token type.</summary>
    private static Task RejectNonAccessTokens(TokenValidatedContext context)
    {
        var principal = context.Principal;
        var profile = context.HttpContext.RequestServices.GetRequiredService<IdentityProfiles>().ForIssuer(principal?.FindFirst("iss")?.Value);
        if (principal is null || profile is null || !profile.IsAccessToken(principal))
        {
            context.Fail("The token is not an access token.");
        }

        return Task.CompletedTask;
    }

    private static string SelectScheme(HttpContext context, GatewayOptions gateway)
    {
        var header = context.Request.Headers.Authorization.ToString();
        if (!header.StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase))
        {
            return UnknownIssuerScheme;
        }

        string issuer;
        try
        {
            issuer = new JsonWebToken(header["Bearer ".Length..].Trim()).Issuer;
        }
        catch (ArgumentException)
        {
            return UnknownIssuerScheme;
        }

        var provider = gateway.Identity.Providers.FirstOrDefault(p => string.Equals(p.Issuer, issuer, StringComparison.Ordinal));
        return provider is null ? UnknownIssuerScheme : SchemeFor(provider.Name);
    }

    private sealed class UnknownIssuerHandler(IOptionsMonitor<AuthenticationSchemeOptions> options, ILoggerFactory logger, UrlEncoder encoder)
        : AuthenticationHandler<AuthenticationSchemeOptions>(options, logger, encoder)
    {
        protected override Task<AuthenticateResult> HandleAuthenticateAsync() =>
            Task.FromResult(Request.Headers.Authorization.Count == 0
                ? AuthenticateResult.NoResult()
                : AuthenticateResult.Fail("Missing, malformed or untrusted bearer token."));
    }
}
