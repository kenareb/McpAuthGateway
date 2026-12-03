using System.Collections.Generic;
using System.Linq;
using System.Security.Claims;
using McpAuthGateway.Core.Identity;

namespace McpAuthGateway.IdentityAdapters.Auth0;

/// <summary>
/// Auth0 access tokens: roles from the namespaced <c>RoleClaim</c> (set by a post-login Action) and the RBAC
/// <c>permissions</c> claim ("Add Permissions in the Access Token"). Both sources are combined.
/// </summary>
public sealed class Auth0IdentityProfile(IdentityProviderOptions options, string audience)
    : ClaimsProfileBase(ProfileType, options, audience)
{
    public const string ProfileType = "auth0";

    public static IdentityProfileRegistration Registration { get; } =
        new(ProfileType, (options, audience) => new Auth0IdentityProfile(options, audience));

    protected override IEnumerable<string> ReadRoles(ClaimsPrincipal principal)
    {
        var roles = Values(principal, "permissions");
        return Options.RoleClaim is { Length: > 0 } roleClaim
            ? roles.Concat(Values(principal, roleClaim))
            : roles;
    }
}
