using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using McpAuthGateway.Core.Identity;

namespace McpAuthGateway.Core.Connectors;

public enum DownstreamAuthMode
{
    None,
    ClientCredentials,
    TokenExchange,
}

public sealed record ConnectorCredentialRequest(string ConnectorName, Subject OnBehalfOf, DownstreamAuthMode Mode);

/// <param name="AccessToken"><c>null</c> for <see cref="DownstreamAuthMode.None"/>.</param>
public sealed record ConnectorCredential(DownstreamAuthMode Mode, SecretString? AccessToken)
{
    public static ConnectorCredential Anonymous { get; } = new(DownstreamAuthMode.None, null);
}

public interface IConnectorCredentialProvider
{
    ValueTask<ConnectorCredential> GetAsync(ConnectorCredentialRequest request, CancellationToken ct);
}

/// <param name="SubjectToken">Incoming token; sent only as <c>subject_token</c> to the IdP, never to the downstream API.</param>
/// <param name="Audience">Target audience of the downstream API.</param>
/// <param name="ActorToken">Optional: identity of the gateway acting as actor.</param>
public sealed record TokenExchangeRequest(
    SecretString SubjectToken,
    string Audience,
    IReadOnlySet<string> Scopes,
    SecretString? ActorToken);

public sealed record ExchangedToken(SecretString AccessToken, DateTimeOffset ExpiresAt);

/// <summary>RFC 8693 token exchange client.</summary>
public interface ITokenExchangeClient
{
    ValueTask<ExchangedToken> ExchangeAsync(TokenExchangeRequest request, CancellationToken ct);
}

/// <summary>Raw token of the caller. Only the token exchange credential provider may use it.</summary>
public interface ISubjectTokenAccessor
{
    SecretString GetSubjectToken();
}
