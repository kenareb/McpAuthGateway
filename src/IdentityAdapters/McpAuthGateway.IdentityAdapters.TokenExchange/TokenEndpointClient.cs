using System;
using System.Collections.Generic;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using McpAuthGateway.Core.Connectors;

namespace McpAuthGateway.IdentityAdapters.TokenExchange;

public enum ClientAuthenticationMethod
{
    /// <summary>HTTP Basic with the form-encoded client ID and secret (RFC 6749, section 2.3.1).</summary>
    ClientSecretBasic,

    /// <summary><c>client_id</c> and <c>client_secret</c> in the form body.</summary>
    ClientSecretPost,
}

/// <summary>Which form parameter names the downstream API (RFC 8693 allows both).</summary>
public enum AudienceParameter
{
    /// <summary><c>audience</c>: logical name, e.g. a Keycloak client ID.</summary>
    Audience,

    /// <summary><c>resource</c>: absolute URI of the API (RFC 8707).</summary>
    Resource,
}

/// <summary>The gateway's own client at the token endpoint of its identity provider.</summary>
public sealed class TokenEndpointOptions
{
    public const string Section = "Gateway:DownstreamAuth";

    public string TokenEndpoint { get; set; } = string.Empty;

    public string ClientId { get; set; } = string.Empty;

    /// <summary>Only from user secrets or the environment, never from a file in the repository.</summary>
    public string? ClientSecret { get; set; }

    public ClientAuthenticationMethod ClientAuthentication { get; set; } = ClientAuthenticationMethod.ClientSecretBasic;

    public AudienceParameter AudienceParameter { get; set; } = AudienceParameter.Audience;

    public int TimeoutSeconds { get; set; } = 5;
}

/// <summary>A token endpoint answered with an error or an unusable response. The message never contains tokens.</summary>
public sealed class TokenEndpointException : Exception
{
    public TokenEndpointException()
    {
    }

    public TokenEndpointException(string message)
        : base(message)
    {
    }

    public TokenEndpointException(string message, Exception innerException)
        : base(message, innerException)
    {
    }
}

/// <summary>Form POST to the token endpoint with client authentication; parses the token response.</summary>
internal sealed partial class TokenEndpointClient
{
    private const int MaxResponseBytes = 64 * 1024;
    private static readonly TimeSpan DefaultLifetime = TimeSpan.FromSeconds(60);

    private readonly Func<HttpClient> _http;
    private readonly TokenEndpointOptions _options;
    private readonly TimeProvider _time;
    private readonly Uri _endpoint;

    public TokenEndpointClient(Func<HttpClient> http, TokenEndpointOptions options, TimeProvider time)
    {
        ArgumentNullException.ThrowIfNull(http);
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(time);
        if (!Uri.TryCreate(options.TokenEndpoint, UriKind.Absolute, out var endpoint))
        {
            throw new ArgumentException("TokenEndpoint must be an absolute URI.", nameof(options));
        }

        ArgumentException.ThrowIfNullOrWhiteSpace(options.ClientId, nameof(options));
        _http = http;
        _options = options;
        _time = time;
        _endpoint = endpoint;
    }

    public AudienceParameter AudienceParameter => _options.AudienceParameter;

    public async Task<ExchangedToken> RequestAsync(List<KeyValuePair<string, string>> form, CancellationToken ct)
    {
        using var message = new HttpRequestMessage(HttpMethod.Post, _endpoint);
        var secret = string.IsNullOrEmpty(_options.ClientSecret) ? null : new SecretString(_options.ClientSecret);
        if (_options.ClientAuthentication == ClientAuthenticationMethod.ClientSecretBasic && secret is not null)
        {
            var credentials = Uri.EscapeDataString(_options.ClientId) + ":" + Uri.EscapeDataString(secret.Reveal());
            message.Headers.Authorization = new AuthenticationHeaderValue("Basic", Convert.ToBase64String(Encoding.UTF8.GetBytes(credentials)));
        }
        else
        {
            form.Add(new("client_id", _options.ClientId));
            if (secret is not null)
            {
                form.Add(new("client_secret", secret.Reveal()));
            }
        }

        message.Content = new FormUrlEncodedContent(form);
        message.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));

        using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        cts.CancelAfter(TimeSpan.FromSeconds(_options.TimeoutSeconds));
        HttpResponseMessage response;
        try
        {
            response = await _http().SendAsync(message, HttpCompletionOption.ResponseHeadersRead, cts.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException ex) when (!ct.IsCancellationRequested)
        {
            throw new TokenEndpointException("Token endpoint did not answer in time.", ex);
        }
        catch (HttpRequestException ex)
        {
            throw new TokenEndpointException("Token endpoint is not reachable.", ex);
        }

        using (response)
        {
            var body = await ReadAsync(response, cts.Token).ConfigureAwait(false);
            if (!response.IsSuccessStatusCode)
            {
                throw new TokenEndpointException($"Token endpoint rejected the request ({(int)response.StatusCode}, {ErrorCode(body)}).");
            }

            return Parse(body);
        }
    }

    private static async Task<byte[]> ReadAsync(HttpResponseMessage response, CancellationToken ct)
    {
        if (response.Content.Headers.ContentLength > MaxResponseBytes)
        {
            throw new TokenEndpointException("Token endpoint response is too large.");
        }

        var stream = await response.Content.ReadAsStreamAsync(ct).ConfigureAwait(false);
        await using (stream.ConfigureAwait(false))
        {
            var buffer = new byte[MaxResponseBytes + 1];
            var total = 0;
            int read;
            while ((read = await stream.ReadAsync(buffer.AsMemory(total), ct).ConfigureAwait(false)) > 0)
            {
                total += read;
                if (total > MaxResponseBytes)
                {
                    throw new TokenEndpointException("Token endpoint response is too large.");
                }
            }

            return buffer[..total];
        }
    }

    /// <summary>Only a well-formed OAuth error code is reported; descriptions may echo request data.</summary>
    private static string ErrorCode(byte[] body)
    {
        try
        {
            using var json = JsonDocument.Parse(body);
            if (json.RootElement.ValueKind == JsonValueKind.Object
                && json.RootElement.TryGetProperty("error", out var error)
                && error.ValueKind == JsonValueKind.String
                && ErrorPattern().IsMatch(error.GetString()!))
            {
                return error.GetString()!;
            }
        }
        catch (JsonException)
        {
        }

        return "no error code";
    }

    private ExchangedToken Parse(byte[] body)
    {
        try
        {
            using var json = JsonDocument.Parse(body);
            var root = json.RootElement;
            if (root.ValueKind != JsonValueKind.Object
                || !root.TryGetProperty("access_token", out var token)
                || token.ValueKind != JsonValueKind.String
                || string.IsNullOrEmpty(token.GetString()))
            {
                throw new TokenEndpointException("Token endpoint response has no access_token.");
            }

            if (root.TryGetProperty("token_type", out var type) && type.ValueKind == JsonValueKind.String
                && !string.Equals(type.GetString(), "Bearer", StringComparison.OrdinalIgnoreCase))
            {
                throw new TokenEndpointException("Token endpoint issued a token that is not a bearer token.");
            }

            var lifetime = root.TryGetProperty("expires_in", out var expiresIn) && expiresIn.TryGetInt32(out var seconds) && seconds > 0
                ? TimeSpan.FromSeconds(seconds)
                : DefaultLifetime;
            return new ExchangedToken(new SecretString(token.GetString()!), _time.GetUtcNow() + lifetime);
        }
        catch (JsonException ex)
        {
            throw new TokenEndpointException("Token endpoint response is not valid JSON.", ex);
        }
    }

    [GeneratedRegex("^[a-z_]{1,64}$")]
    private static partial Regex ErrorPattern();
}
