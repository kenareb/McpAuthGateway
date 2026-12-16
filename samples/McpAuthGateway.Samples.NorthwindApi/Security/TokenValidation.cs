using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Claims;
using System.Text.Json;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;

namespace McpAuthGateway.Samples.NorthwindApi.Security;

/// <summary>Configuration section <c>Northwind:Token</c>.</summary>
public sealed class TokenOptions
{
    public const string Section = "Northwind:Token";

    public string Issuer { get; set; } = string.Empty;

    /// <summary>Optional: where to read the metadata if the issuer's URL is not reachable from here (containers).</summary>
    public string? MetadataAddress { get; set; }

    public bool RequireHttpsMetadata { get; set; } = true;

    public string Audience { get; set; } = "northwind-api";

    public string Scope { get; set; } = "odata.read";

    /// <summary>The only client (<c>azp</c>) that may call with a user's token: the gateway that exchanged it.</summary>
    public string AuthorizedParty { get; set; } = string.Empty;
}

/// <summary>
/// Accepts only tokens that were exchanged for this service. The token a user presents to the gateway has another
/// audience and gets 401; a token without the scope or from another client gets 403.
/// </summary>
public static class TokenValidation
{
    public const string Policy = "exchanged-token";

    public static void AddTokenValidation(this IServiceCollection services, IConfiguration configuration)
    {
        ArgumentNullException.ThrowIfNull(configuration);
        var options = configuration.GetSection(TokenOptions.Section).Get<TokenOptions>() ?? new TokenOptions();
        if (string.IsNullOrWhiteSpace(options.Issuer) || string.IsNullOrWhiteSpace(options.AuthorizedParty))
        {
            throw new InvalidOperationException($"{TokenOptions.Section}:Issuer and {TokenOptions.Section}:AuthorizedParty are required.");
        }

        services.AddAuthentication(JwtBearerDefaults.AuthenticationScheme).AddJwtBearer(o =>
        {
            o.Authority = options.Issuer;
            if (options.MetadataAddress is { Length: > 0 } metadata)
            {
                o.MetadataAddress = metadata;
            }

            o.RequireHttpsMetadata = options.RequireHttpsMetadata;
            o.MapInboundClaims = false;
            o.TokenValidationParameters.ValidIssuer = options.Issuer;
            o.TokenValidationParameters.ValidAudience = options.Audience;
            o.TokenValidationParameters.ClockSkew = TimeSpan.FromSeconds(30);
            o.Events = new JwtBearerEvents { OnTokenValidated = RequireUserAccessToken };
        });
        services.AddAuthorizationBuilder().AddPolicy(Policy, p => p
            .RequireAuthenticatedUser()
            .RequireAssertion(c => Scopes(c.User).Contains(options.Scope, StringComparer.Ordinal))
            .RequireClaim("azp", options.AuthorizedParty));
    }

    public static Caller ToCaller(ClaimsPrincipal user) =>
        new(Required(user, "iss"), Required(user, "sub"), Required(user, "azp"), Scopes(user), Roles(user));

    /// <summary>Keycloak marks access tokens with <c>typ: Bearer</c>; ID tokens are not accepted.</summary>
    private static Task RequireUserAccessToken(TokenValidatedContext context)
    {
        if (context.Principal?.FindFirst("typ")?.Value != "Bearer" || string.IsNullOrEmpty(context.Principal.FindFirst("sub")?.Value))
        {
            context.Fail("The token is not an access token of a user.");
        }

        return Task.CompletedTask;
    }

    private static string Required(ClaimsPrincipal user, string claim) =>
        user.FindFirst(claim)?.Value ?? throw new InvalidOperationException($"The validated token has no '{claim}'.");

    private static string[] Scopes(ClaimsPrincipal user) =>
        (user.FindFirst("scope")?.Value ?? string.Empty).Split(' ', StringSplitOptions.RemoveEmptyEntries);

    /// <summary>Keycloak realm roles, without Keycloak's built-in ones.</summary>
    private static List<string> Roles(ClaimsPrincipal user)
    {
        if (user.FindFirst("realm_access")?.Value is not { } access)
        {
            return [];
        }

        using var json = JsonDocument.Parse(access);
        return json.RootElement.TryGetProperty("roles", out var roles) && roles.ValueKind == JsonValueKind.Array
            ? roles.EnumerateArray().Select(r => r.GetString()).OfType<string>()
                .Where(r => r is not ("offline_access" or "uma_authorization") && !r.StartsWith("default-roles-", StringComparison.Ordinal))
                .Order(StringComparer.Ordinal).ToList()
            : [];
    }
}
