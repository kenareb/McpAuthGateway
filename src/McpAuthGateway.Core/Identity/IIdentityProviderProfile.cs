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
}
