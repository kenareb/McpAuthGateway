using System;

namespace McpAuthGateway.Core.Identity;

/// <summary>Configuration of one trusted identity provider (<c>Gateway:Identity:Providers</c>).</summary>
public sealed class IdentityProviderOptions
{
    /// <summary>Unique name, also used for the authentication scheme.</summary>
    public string Name { get; set; } = string.Empty;

    /// <summary>Profile type, e.g. <c>keycloak</c> or <c>auth0</c>.</summary>
    public string Type { get; set; } = string.Empty;

    /// <summary>Exact <c>iss</c> value of the tokens.</summary>
    public string Issuer { get; set; } = string.Empty;

    /// <summary>Expected audience; defaults to the gateway's canonical URI.</summary>
    public string? Audience { get; set; }

    /// <summary>Optional override of the OpenID metadata address (e.g. container-internal URL).</summary>
    public string? MetadataAddress { get; set; }

    public bool RequireHttpsMetadata { get; set; } = true;

    /// <summary>Optional claim holding the tenant.</summary>
    public string? TenantClaim { get; set; }

    /// <summary>Optional claim holding roles (e.g. a namespaced Auth0 claim).</summary>
    public string? RoleClaim { get; set; }

    /// <summary>Optional client whose client roles are added (Keycloak <c>resource_access.&lt;client&gt;.roles</c>).</summary>
    public string? ClientRolesFrom { get; set; }
}

/// <summary>Registers a profile type so the host can create profiles from configuration.</summary>
/// <param name="Create">Creates a profile from its options and the effective audience.</param>
public sealed record IdentityProfileRegistration(string Type, Func<IdentityProviderOptions, string, IIdentityProviderProfile> Create);
