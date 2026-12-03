using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using McpAuthGateway.Core.Connectors;

namespace McpAuthGateway.IdentityAdapters.TokenExchange;

/// <summary>
/// Credentials for <see cref="DownstreamAuthMode.TokenExchange"/>: exchanges the caller's token for a token with the
/// connector's audience and scopes. The incoming token goes only to the token endpoint, never downstream.
/// Exchanged tokens are cached per (issuer, subject, audience, scopes), never across users. Every failure throws (fail closed).
/// </summary>
/// <remarks>This is the only type allowed to use <see cref="ISubjectTokenAccessor"/> (architecture test).</remarks>
public sealed class TokenExchangeCredentialProvider : IConnectorCredentialProvider
{
    private readonly ISubjectTokenAccessor _subjectToken;
    private readonly ITokenExchangeClient _client;
    private readonly IReadOnlyDictionary<string, DownstreamTokenOptions> _connectors;
    private readonly TokenCache _cache;

    public TokenExchangeCredentialProvider(
        ISubjectTokenAccessor subjectToken,
        ITokenExchangeClient client,
        IReadOnlyDictionary<string, DownstreamTokenOptions> connectors,
        TimeProvider time)
    {
        ArgumentNullException.ThrowIfNull(subjectToken);
        ArgumentNullException.ThrowIfNull(client);
        ArgumentNullException.ThrowIfNull(connectors);
        _subjectToken = subjectToken;
        _client = client;
        _connectors = connectors;
        _cache = new TokenCache(time);
    }

    public async ValueTask<ConnectorCredential> GetAsync(ConnectorCredentialRequest request, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(request);
        if (request.Mode != DownstreamAuthMode.TokenExchange)
        {
            throw new InvalidOperationException($"{nameof(TokenExchangeCredentialProvider)} cannot serve mode {request.Mode}.");
        }

        var options = TokenCache.OptionsFor(_connectors, request.ConnectorName);
        var scopes = options.Scopes.ToHashSet(StringComparer.Ordinal);
        var subject = request.OnBehalfOf;
        var key = TokenCache.Key(subject.Issuer, subject.SubjectId, options.Audience, scopes);

        var token = await _cache.GetOrAddAsync(
            key,
            options.CacheSeconds,
            () => _client.ExchangeAsync(new TokenExchangeRequest(_subjectToken.GetSubjectToken(), options.Audience, scopes, null), ct)).ConfigureAwait(false);
        return new ConnectorCredential(DownstreamAuthMode.TokenExchange, token.AccessToken);
    }
}

/// <summary>Credentials for <see cref="DownstreamAuthMode.ClientCredentials"/>: the gateway's own identity, cached per audience and scopes.</summary>
public sealed class ClientCredentialsCredentialProvider : IConnectorCredentialProvider
{
    private readonly ClientCredentialsTokenClient _client;
    private readonly IReadOnlyDictionary<string, DownstreamTokenOptions> _connectors;
    private readonly TokenCache _cache;

    public ClientCredentialsCredentialProvider(ClientCredentialsTokenClient client, IReadOnlyDictionary<string, DownstreamTokenOptions> connectors, TimeProvider time)
    {
        ArgumentNullException.ThrowIfNull(client);
        ArgumentNullException.ThrowIfNull(connectors);
        _client = client;
        _connectors = connectors;
        _cache = new TokenCache(time);
    }

    public async ValueTask<ConnectorCredential> GetAsync(ConnectorCredentialRequest request, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(request);
        if (request.Mode != DownstreamAuthMode.ClientCredentials)
        {
            throw new InvalidOperationException($"{nameof(ClientCredentialsCredentialProvider)} cannot serve mode {request.Mode}.");
        }

        var options = TokenCache.OptionsFor(_connectors, request.ConnectorName);
        var scopes = options.Scopes.ToHashSet(StringComparer.Ordinal);
        var key = TokenCache.Key(null, null, options.Audience, scopes);
        var token = await _cache.GetOrAddAsync(key, options.CacheSeconds, () => _client.GetTokenAsync(options.Audience, scopes, ct)).ConfigureAwait(false);
        return new ConnectorCredential(DownstreamAuthMode.ClientCredentials, token.AccessToken);
    }
}

/// <summary>Short-lived token cache; entries expire before the token does.</summary>
internal sealed class TokenCache(TimeProvider time)
{
    public static readonly TimeSpan SafetyMargin = TimeSpan.FromSeconds(10);
    private const int MaxEntries = 10_000;

    private readonly ConcurrentDictionary<string, (ExchangedToken Token, DateTimeOffset CachedUntil)> _entries = new(StringComparer.Ordinal);

    public static DownstreamTokenOptions OptionsFor(IReadOnlyDictionary<string, DownstreamTokenOptions> connectors, string connector) =>
        connectors.TryGetValue(connector, out var options) && !string.IsNullOrWhiteSpace(options.Audience)
            ? options
            : throw new InvalidOperationException($"No downstream token settings for connector '{connector}'.");

    public static string Key(string? issuer, string? subject, string audience, IReadOnlySet<string> scopes)
    {
        var sb = new StringBuilder();
        foreach (var part in new[] { issuer, subject, audience, string.Join(' ', scopes.Order(StringComparer.Ordinal)) })
        {
            var value = part ?? "\0";
            sb.Append(value.Length.ToString(CultureInfo.InvariantCulture)).Append(':').Append(value);
        }

        return sb.ToString();
    }

    public async ValueTask<ExchangedToken> GetOrAddAsync(string key, int cacheSeconds, Func<ValueTask<ExchangedToken>> fetch)
    {
        var now = time.GetUtcNow();
        if (_entries.TryGetValue(key, out var entry))
        {
            if (entry.CachedUntil > now)
            {
                return entry.Token;
            }

            _entries.TryRemove(key, out _);
        }

        var token = await fetch().ConfigureAwait(false);
        var until = Min(now + TimeSpan.FromSeconds(Math.Max(0, cacheSeconds)), token.ExpiresAt - SafetyMargin);
        if (until > now)
        {
            if (_entries.Count >= MaxEntries)
            {
                _entries.Clear();
            }

            _entries[key] = (token, until);
        }

        return token;
    }

    private static DateTimeOffset Min(DateTimeOffset a, DateTimeOffset b) => a < b ? a : b;
}
