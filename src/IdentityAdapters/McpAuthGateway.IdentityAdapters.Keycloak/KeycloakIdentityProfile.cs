using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Claims;
using McpAuthGateway.Core.Identity;

namespace McpAuthGateway.IdentityAdapters.Keycloak;

/// <summary>
/// Keycloak access tokens: roles under <c>realm_access.roles</c>, optionally client roles under
/// <c>resource_access.&lt;ClientRolesFrom&gt;.roles</c> and a flat <c>RoleClaim</c>.
/// Keycloak's built-in roles (<c>default-roles-*</c>, <c>offline_access</c>, <c>uma_authorization</c>) are dropped.
/// </summary>
public sealed class KeycloakIdentityProfile(IdentityProviderOptions options, string audience)
    : ClaimsProfileBase(ProfileType, options, audience)
{
    public const string ProfileType = "keycloak";

    public static IdentityProfileRegistration Registration { get; } =
        new(ProfileType, (options, audience) => new KeycloakIdentityProfile(options, audience));

    /// <summary>
    /// Keycloak writes the token type into the <c>typ</c> claim: <c>Bearer</c> for access tokens, <c>ID</c> for ID
    /// tokens. An ID token issued to a client whose ID equals the gateway's audience (the gateway client used for
    /// token exchange) would otherwise pass the audience check.
    /// </summary>
    public override bool IsAccessToken(ClaimsPrincipal principal) =>
        string.Equals(Optional(principal, "typ"), "Bearer", StringComparison.Ordinal);

    protected override IEnumerable<string> ReadRoles(ClaimsPrincipal principal)
    {
        var roles = ValuesAt(principal, "realm_access", "roles");
        if (Options.ClientRolesFrom is { Length: > 0 } client)
        {
            roles = roles.Concat(ValuesAt(principal, "resource_access", client, "roles"));
        }

        if (Options.RoleClaim is { Length: > 0 } roleClaim)
        {
            roles = roles.Concat(Values(principal, roleClaim));
        }

        return roles.Where(r => !IsBuiltIn(r));
    }

    private static bool IsBuiltIn(string role) =>
        role.StartsWith("default-roles-", StringComparison.Ordinal)
        || role is "offline_access" or "uma_authorization";
}
