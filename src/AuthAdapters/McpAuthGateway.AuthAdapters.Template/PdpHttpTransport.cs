using System;
using System.Net;
using System.Net.Http;
using System.Net.Http.Json;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;

namespace McpAuthGateway.AuthAdapters.Template;

/// <summary>Answer of <see cref="PdpHttpTransport.SendAsync"/>: either a JSON document (dispose it) or an error code.</summary>
public sealed class PdpResponse : IDisposable
{
    private PdpResponse(JsonDocument? document, string? error)
    {
        Document = document;
        Error = error;
    }

    /// <summary>The parsed body of a <c>200 OK</c> answer; <c>null</c> if <see cref="Error"/> is set.</summary>
    public JsonDocument? Document { get; }

    /// <summary>
    /// <c>pdp_unreachable</c>, <c>pdp_status_{code}</c> or <c>pdp_invalid_response</c>; meant for
    /// <see cref="McpAuthGateway.Core.Authorization.Indeterminate"/>.
    /// </summary>
    public string? Error { get; }

    public static PdpResponse Ok(JsonDocument document) => new(document, null);

    public static PdpResponse Failed(string error) => new(null, error);

    public void Dispose() => Document?.Dispose();
}

/// <summary>
/// JSON over HTTP for PDP adapters, fail closed: transient failures (network error, 5xx, 429) are retried
/// <c>retries</c> times, which is safe because decision queries have no side effects; every other non-200 status and
/// every unreadable body becomes an error code instead of an exception. Cancellation is passed through.
/// </summary>
public static class PdpHttpTransport
{
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web);

    /// <param name="body"><c>null</c> sends no content (e.g. for <c>GET</c>); otherwise serialized with web defaults.</param>
    public static async ValueTask<PdpResponse> SendAsync(HttpClient client, HttpMethod method, Uri endpoint, object? body, int retries, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(client);
        ArgumentNullException.ThrowIfNull(method);
        ArgumentNullException.ThrowIfNull(endpoint);

        for (var attempt = 0; ; attempt++)
        {
            try
            {
                using var request = new HttpRequestMessage(method, endpoint);
                if (body is not null)
                {
                    request.Content = JsonContent.Create(body, options: Json);
                }

                using var response = await client.SendAsync(request, ct).ConfigureAwait(false);
                if (IsTransient(response.StatusCode) && attempt < retries)
                {
                    continue;
                }

                if (response.StatusCode != HttpStatusCode.OK)
                {
                    return PdpResponse.Failed($"pdp_status_{(int)response.StatusCode}");
                }

                var stream = await response.Content.ReadAsStreamAsync(ct).ConfigureAwait(false);
                await using (stream.ConfigureAwait(false))
                {
                    return PdpResponse.Ok(await JsonDocument.ParseAsync(stream, cancellationToken: ct).ConfigureAwait(false));
                }
            }
            catch (HttpRequestException) when (attempt < retries)
            {
            }
            catch (HttpRequestException)
            {
                return PdpResponse.Failed("pdp_unreachable");
            }
            catch (JsonException)
            {
                return PdpResponse.Failed("pdp_invalid_response");
            }
        }
    }

    private static bool IsTransient(HttpStatusCode status) => status is HttpStatusCode.TooManyRequests || (int)status >= 500;
}
