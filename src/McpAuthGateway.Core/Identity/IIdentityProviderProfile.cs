using System.Collections.Generic;
using System.Security.Claims;

namespace McpAuthGateway.Core.Identity;

/// <summary>Validation rules of an identity provider.</summary>
public sealed record IdpValidationHints(string Issuer, IReadOnlyList<string> ValidAudiences);

/// <summary>Per-IdP profile: issuer detection, audience rules and claim mapping.</summary>
public interface IIdentityProviderProfile
{
    string Name { get; }

    IdpValidationHints Validation { get; }

    bool Matches(string issuer);

    /// <summary>Maps the claims to a <see cref="Subject"/>. Missing mandatory claims throw <see cref="SubjectMappingException"/>.</summary>
    Subject MapToSubject(ClaimsPrincipal principal);

    /// <summary>
    /// Whether a validated token is an access token, for IdPs that mark the token type in a claim (Keycloak:
    /// <c>typ</c> = <c>Bearer</c>, while ID tokens carry <c>ID</c>). Other tokens are rejected with 401. The default
    /// accepts every token; the header type (RFC 9068 <c>at+jwt</c>) is checked separately through
    /// <see cref="IdentityProviderOptions.ValidTypes"/>.
    /// </summary>
    bool IsAccessToken(ClaimsPrincipal principal) => true;
}
