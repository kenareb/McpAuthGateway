using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading.Tasks;
using McpAuthGateway.Core.Connectors;
using McpAuthGateway.Core.Identity;
using McpAuthGateway.Host.Configuration;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace McpAuthGateway.Host.Authentication;

/// <summary>Identity provider profiles created from configuration and the registered profile types.</summary>
internal sealed class IdentityProfiles
{
    public IdentityProfiles(IOptions<GatewayOptions> options, IEnumerable<IdentityProfileRegistration> registrations)
    {
        var gateway = options.Value;
        var byType = registrations.ToDictionary(r => r.Type, StringComparer.OrdinalIgnoreCase);
        All = gateway.Identity.Providers
            .Select(p => byType[p.Type].Create(p, p.Audience ?? gateway.CanonicalUri))
            .ToList();
    }

    public IReadOnlyList<IIdentityProviderProfile> All { get; }

    public IIdentityProviderProfile? ForIssuer(string? issuer) =>
        issuer is null ? null : All.FirstOrDefault(p => p.Matches(issuer));
}

/// <summary>Per-request identity: the mapped subject and the raw bearer token.</summary>
internal sealed class RequestIdentity(Subject subject, SecretString token)
{
    public Subject Subject { get; } = subject;

    public SecretString Token { get; } = token;
}

/// <summary>Maps the authenticated principal of every MCP request to a <see cref="Subject"/>; mapping failures are answered with 403.</summary>
internal sealed partial class SubjectResolutionMiddleware(RequestDelegate next, IdentityProfiles profiles, ILogger<SubjectResolutionMiddleware> logger)
{
    public async Task InvokeAsync(HttpContext context)
    {
        if (context.User.Identity?.IsAuthenticated == true)
        {
            var issuer = context.User.FindFirst("iss")?.Value;
            var profile = profiles.ForIssuer(issuer);
            Subject? subject = null;
            try
            {
                subject = profile?.MapToSubject(context.User);
            }
            catch (SubjectMappingException ex)
            {
                Log.MappingFailed(logger, ex, issuer);
            }

            if (subject is null)
            {
                context.Response.StatusCode = StatusCodes.Status403Forbidden;
                return;
            }

            var token = context.Request.Headers.Authorization.ToString()["Bearer ".Length..].Trim();
            context.Features.Set(new RequestIdentity(subject, new SecretString(token)));
        }

        await next(context).ConfigureAwait(false);
    }

    private static partial class Log
    {
        [LoggerMessage(100, LogLevel.Warning, "Token of issuer {Issuer} could not be mapped to a subject.")]
        public static partial void MappingFailed(ILogger logger, Exception ex, string? issuer);
    }
}

/// <summary>Raw token of the current caller, for the token exchange credential provider only.</summary>
internal sealed class HttpSubjectTokenAccessor(IHttpContextAccessor accessor) : ISubjectTokenAccessor
{
    public SecretString GetSubjectToken() =>
        accessor.HttpContext?.Features.Get<RequestIdentity>()?.Token
        ?? throw new InvalidOperationException("No authenticated MCP request in scope.");
}
