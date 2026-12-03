using System;
using System.Linq;
using System.Security.Claims;
using McpAuthGateway.Core.Identity;

namespace McpAuthGateway.TestKit.Identity;

/// <summary>Minimal profile for host tests: roles come from a flat <c>roles</c> claim.</summary>
public sealed class TestIdentityProfile(string trustedIssuer, string audience) : IIdentityProviderProfile
{
    public const string Type = "test";

    public static IdentityProfileRegistration Registration { get; } = new(Type, (options, audience) => new TestIdentityProfile(options.Issuer, audience));

    public string Name => Type;

    public IdpValidationHints Validation { get; } = new(trustedIssuer, [audience]);

    public bool Matches(string issuer) => string.Equals(trustedIssuer, issuer, StringComparison.Ordinal);

    public Subject MapToSubject(ClaimsPrincipal principal)
    {
        ArgumentNullException.ThrowIfNull(principal);
        string Required(string type) => principal.FindFirst(type)?.Value ?? throw new SubjectMappingException($"Claim '{type}' is missing.");

        return new Subject(
            Required("iss"),
            Required("sub"),
            null,
            Required("azp"),
            (principal.FindFirst("scope")?.Value ?? string.Empty).Split(' ', StringSplitOptions.RemoveEmptyEntries).ToHashSet(),
            principal.FindAll("roles").Select(c => c.Value).ToHashSet());
    }
}
