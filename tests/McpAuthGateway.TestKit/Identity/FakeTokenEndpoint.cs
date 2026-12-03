using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;

namespace McpAuthGateway.TestKit.Identity;

/// <summary>A request as the fake token endpoint received it (form fields plus the client authenticated by HTTP Basic).</summary>
public sealed record FakeTokenRequest(IReadOnlyDictionary<string, string> Form, string? BasicClientId);

/// <summary>
/// In-process token endpoint of an identity provider for RFC 8693 token exchange and the client credentials grant.
/// Authenticates the client, validates the <c>subject_token</c> against <see cref="SubjectIssuer"/> and issues tokens
/// signed by the same issuer with the requested audience and scopes.
/// </summary>
public sealed class FakeTokenEndpoint : HttpMessageHandler
{
    public const string Url = "http://idp.fake/token";
    public const string ClientId = "http://localhost:8080/mcp";

    public FakeTokenEndpoint(TestTokenIssuer subjectIssuer, string subjectAudience)
    {
        SubjectIssuer = subjectIssuer;
        SubjectAudience = subjectAudience;
        ClientSecret = Convert.ToHexString(Guid.NewGuid().ToByteArray());
    }

    public TestTokenIssuer SubjectIssuer { get; }

    /// <summary>Audience the incoming (subject) token must carry: the gateway.</summary>
    public string SubjectAudience { get; }

    /// <summary>Random per instance; tests configure the gateway with it.</summary>
    public string ClientSecret { get; }

    public int ExpiresIn { get; set; } = 300;

    /// <summary>When set, every request is answered with this OAuth error (HTTP 400).</summary>
    public string? FailWith { get; set; }

    public ConcurrentQueue<FakeTokenRequest> Requests { get; } = new();

    /// <summary>A handler for <c>IHttpClientFactory</c> that forwards here; disposing it leaves this endpoint intact.</summary>
    public HttpMessageHandler CreateHandler() => new Forwarder(this);

    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(request);
        if (request.Method != HttpMethod.Post || request.RequestUri?.ToString() != Url || request.Content is null)
        {
            return new HttpResponseMessage(HttpStatusCode.NotFound);
        }

        var body = await request.Content.ReadAsStringAsync(cancellationToken).ConfigureAwait(false);
        var form = QueryHelpers.ParseQuery(body).ToDictionary(p => p.Key, p => p.Value.ToString(), StringComparer.Ordinal);
        var (basicId, basicSecret) = Basic(request.Headers.Authorization);
        Requests.Enqueue(new FakeTokenRequest(form, basicId));

        if (FailWith is not null)
        {
            return Error(HttpStatusCode.BadRequest, FailWith);
        }

        var clientId = basicId ?? form.GetValueOrDefault("client_id");
        var secret = basicSecret ?? form.GetValueOrDefault("client_secret");
        if (clientId != ClientId || secret != ClientSecret)
        {
            return Error(HttpStatusCode.Unauthorized, "invalid_client");
        }

        var audience = form.GetValueOrDefault("audience") ?? form.GetValueOrDefault("resource");
        if (string.IsNullOrEmpty(audience))
        {
            return Error(HttpStatusCode.BadRequest, "invalid_target");
        }

        var claims = new Dictionary<string, object> { ["azp"] = ClientId, ["scope"] = form.GetValueOrDefault("scope") ?? string.Empty };
        switch (form.GetValueOrDefault("grant_type"))
        {
            case "urn:ietf:params:oauth:grant-type:token-exchange":
                if (form.GetValueOrDefault("subject_token_type") != "urn:ietf:params:oauth:token-type:access_token")
                {
                    return Error(HttpStatusCode.BadRequest, "invalid_request");
                }

                var subject = await ValidateSubjectTokenAsync(form.GetValueOrDefault("subject_token")).ConfigureAwait(false);
                if (subject is null)
                {
                    return Error(HttpStatusCode.BadRequest, "invalid_grant");
                }

                claims["sub"] = subject;
                break;
            case "client_credentials":
                claims["sub"] = "service-account-gateway";
                break;
            default:
                return Error(HttpStatusCode.BadRequest, "unsupported_grant_type");
        }

        var token = SubjectIssuer.CreateToken(audience, claims, TimeSpan.FromSeconds(ExpiresIn));
        return Json(HttpStatusCode.OK, new Dictionary<string, object>
        {
            ["access_token"] = token,
            ["token_type"] = "Bearer",
            ["expires_in"] = ExpiresIn,
            ["issued_token_type"] = "urn:ietf:params:oauth:token-type:access_token",
        });
    }

    private async Task<string?> ValidateSubjectTokenAsync(string? token)
    {
        if (string.IsNullOrEmpty(token))
        {
            return null;
        }

        var result = await new JsonWebTokenHandler().ValidateTokenAsync(token, new TokenValidationParameters
        {
            ValidIssuer = SubjectIssuer.Issuer,
            ValidAudience = SubjectAudience,
            IssuerSigningKey = SubjectIssuer.Key,
        }).ConfigureAwait(false);
        return result.IsValid ? Claim(result.Claims, "sub") : null;
    }

    internal static string? Claim(IDictionary<string, object> claims, string name) =>
        claims.TryGetValue(name, out var value) ? value as string : null;

    private static (string? Id, string? Secret) Basic(AuthenticationHeaderValue? header)
    {
        if (header is not { Scheme: "Basic", Parameter: { } parameter })
        {
            return (null, null);
        }

        var decoded = Encoding.UTF8.GetString(Convert.FromBase64String(parameter));
        var colon = decoded.IndexOf(':', StringComparison.Ordinal);
        return colon < 0 ? (null, null) : (Uri.UnescapeDataString(decoded[..colon]), Uri.UnescapeDataString(decoded[(colon + 1)..]));
    }

    private static HttpResponseMessage Error(HttpStatusCode status, string error) =>
        Json(status, new Dictionary<string, object> { ["error"] = error, ["error_description"] = "fake endpoint" });

    private static HttpResponseMessage Json(HttpStatusCode status, Dictionary<string, object> body) =>
        new(status) { Content = new StringContent(JsonSerializer.Serialize(body), Encoding.UTF8, "application/json") };

    private sealed class Forwarder(FakeTokenEndpoint endpoint) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            endpoint.SendAsync(request, cancellationToken);
    }
}

/// <summary>Bearer check for the protected mode of the fake OData service: issuer key, audience, scope and a subject.</summary>
public static class DownstreamTokenCheck
{
    public static Func<Microsoft.AspNetCore.Http.HttpRequest, bool> Require(TestTokenIssuer issuer, string audience, string scope) => request =>
    {
        var header = request.Headers.Authorization.ToString();
        if (!header.StartsWith("Bearer ", StringComparison.Ordinal))
        {
            return false;
        }

        var result = new JsonWebTokenHandler().ValidateTokenAsync(header["Bearer ".Length..], new TokenValidationParameters
        {
            ValidIssuer = issuer.Issuer,
            ValidAudience = audience,
            IssuerSigningKey = issuer.Key,
        }).GetAwaiter().GetResult();

        return result.IsValid
            && FakeTokenEndpoint.Claim(result.Claims, "sub") is { Length: > 0 }
            && FakeTokenEndpoint.Claim(result.Claims, "scope") is { } scopes
            && scopes.Split(' ').Contains(scope, StringComparer.Ordinal);
    };
}
