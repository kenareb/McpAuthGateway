using System;

namespace McpAuthGateway.Core.Identity;

/// <summary>Thrown by <see cref="IIdentityProviderProfile.MapToSubject"/> when a mandatory claim is missing or malformed.</summary>
public sealed class SubjectMappingException : Exception
{
    public SubjectMappingException()
    {
    }

    public SubjectMappingException(string message)
        : base(message)
    {
    }

    public SubjectMappingException(string message, Exception innerException)
        : base(message, innerException)
    {
    }
}
