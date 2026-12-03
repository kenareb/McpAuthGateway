using System;
using System.Collections.Generic;
using System.Linq;
using System.Net.Http;
using System.Threading;
using System.Threading.Tasks;
using McpAuthGateway.Core.Connectors;

namespace McpAuthGateway.IdentityAdapters.TokenExchange;

/// <summary>
/// Generic RFC 8693 client: <c>grant_type=urn:ietf:params:oauth:grant-type:token-exchange</c> with the caller's
/// access token as <c>subject_token</c>, the downstream audience (or resource), the scopes and an optional actor token.
/// IdP specifics (Keycloak standard token exchange, Auth0 custom token exchange) are documented in <c>docs/token-exchange.md</c>.
/// </summary>
public sealed class Rfc8693TokenExchangeClient : ITokenExchangeClient
{
    public const string GrantType = "urn:ietf:params:oauth:grant-type:token-exchange";
    public const string AccessTokenType = "urn:ietf:params:oauth:token-type:access_token";

    private readonly TokenEndpointClient _endpoint;

    public Rfc8693TokenExchangeClient(Func<HttpClient> http, TokenEndpointOptions options, TimeProvider time)
    {
        _endpoint = new TokenEndpointClient(http, options, time);
    }

    public async ValueTask<ExchangedToken> ExchangeAsync(TokenExchangeRequest request, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentException.ThrowIfNullOrWhiteSpace(request.Audience);
        var form = new List<KeyValuePair<string, string>>
        {
            new("grant_type", GrantType),
            new("subject_token", request.SubjectToken.Reveal()),
            new("subject_token_type", AccessTokenType),
            new("requested_token_type", AccessTokenType),
            new(_endpoint.AudienceParameter == AudienceParameter.Resource ? "resource" : "audience", request.Audience),
        };

        if (request.Scopes.Count > 0)
        {
            form.Add(new("scope", string.Join(' ', request.Scopes.Order(StringComparer.Ordinal))));
        }

        if (request.ActorToken is not null)
        {
            form.Add(new("actor_token", request.ActorToken.Reveal()));
            form.Add(new("actor_token_type", AccessTokenType));
        }

        return await _endpoint.RequestAsync(form, ct).ConfigureAwait(false);
    }
}

/// <summary>OAuth client credentials grant: a token carrying only the gateway's own identity.</summary>
public sealed class ClientCredentialsTokenClient
{
    private readonly TokenEndpointClient _endpoint;

    public ClientCredentialsTokenClient(Func<HttpClient> http, TokenEndpointOptions options, TimeProvider time)
    {
        _endpoint = new TokenEndpointClient(http, options, time);
    }

    public async ValueTask<ExchangedToken> GetTokenAsync(string audience, IReadOnlySet<string> scopes, CancellationToken ct)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(audience);
        ArgumentNullException.ThrowIfNull(scopes);
        var form = new List<KeyValuePair<string, string>>
        {
            new("grant_type", "client_credentials"),
            new(_endpoint.AudienceParameter == AudienceParameter.Resource ? "resource" : "audience", audience),
        };

        if (scopes.Count > 0)
        {
            form.Add(new("scope", string.Join(' ', scopes.Order(StringComparer.Ordinal))));
        }

        return await _endpoint.RequestAsync(form, ct).ConfigureAwait(false);
    }
}
