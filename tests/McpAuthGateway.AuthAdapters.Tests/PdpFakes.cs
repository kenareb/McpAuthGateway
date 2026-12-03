using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using McpAuthGateway.Core.Authorization;

namespace McpAuthGateway.AuthAdapters.Tests;

/// <summary>A recorded request to a fake PDP server.</summary>
internal sealed record FakeRequest(HttpMethod Method, string PathAndQuery, JsonElement? Body, string? Authorization);

/// <summary>HTTP server stand-in whose answer is computed from the request; records every request.</summary>
internal sealed class FakeHttpServer(Func<FakeRequest, HttpResponseMessage> answer) : HttpMessageHandler
{
    public List<FakeRequest> Requests { get; } = [];

    public static HttpResponseMessage Json(string json, HttpStatusCode status = HttpStatusCode.OK) =>
        new(status) { Content = new StringContent(json, Encoding.UTF8, "application/json") };

    public static HttpResponseMessage Json(object value) => Json(JsonSerializer.Serialize(value));

    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        JsonElement? body = request.Content is null ? null : JsonElement.Parse(await request.Content.ReadAsStringAsync(cancellationToken));
        var recorded = new FakeRequest(request.Method, request.RequestUri!.PathAndQuery, body, request.Headers.Authorization?.ToString());
        lock (Requests)
        {
            Requests.Add(recorded);
        }

        return answer(recorded);
    }
}

/// <summary>
/// Minimal OpenFGA HTTP API for unit tests: stores, latest model, <c>batch-check</c> and <c>list-objects</c> over direct
/// tuples. Usersets are matched literally, which is all the gateway's model needs.
/// </summary>
internal sealed class FakeOpenFga
{
    public const string StoreId = "01STORE";
    public const string ModelId = "01MODEL";

    public FakeOpenFga(IEnumerable<(string User, string Relation, string Object)> tuples)
    {
        Tuples = tuples.ToHashSet();
        Server = new FakeHttpServer(Answer);
    }

    public HashSet<(string User, string Relation, string Object)> Tuples { get; }

    public FakeHttpServer Server { get; }

    public List<string> StoreNames { get; } = ["mcp-auth-gateway"];

    public string? LatestModel { get; set; } = ModelId;

    /// <summary>Objects for which every check answers with an error.</summary>
    public HashSet<string> FailingObjects { get; } = [];

    public HttpStatusCode? Status { get; set; }

    /// <summary>The demo store as tuples (role grants and row filters).</summary>
    public static IEnumerable<(string, string, string)> DemoTuples(IReadOnlyDictionary<string, string[]> grants, IReadOnlyDictionary<string, string[]> filters) =>
        grants.SelectMany(g => g.Value.Select(a => ($"role:{g.Key}#assignee", "granted", "action:" + a.Replace(':', '.'))))
            .Concat(filters.SelectMany(f => f.Value.Select(id => ($"role:{f.Key}#assignee", "applies_to", "row_filter:" + id))));

    public List<FakeRequest> Requests => Server.Requests;

    private HttpResponseMessage Answer(FakeRequest request)
    {
        if (Status is { } status)
        {
            return FakeHttpServer.Json("{}", status);
        }

        var path = request.PathAndQuery;
        if (request.Method == HttpMethod.Get && path.StartsWith("/stores?name=", StringComparison.Ordinal))
        {
            var name = Uri.UnescapeDataString(path["/stores?name=".Length..]);
            var stores = StoreNames.Select((n, i) => new { id = i == 0 ? StoreId : StoreId + i.ToString(CultureInfo.InvariantCulture), name = n }).Where(s => s.name == name);
            return FakeHttpServer.Json(new { stores, continuation_token = "" });
        }

        if (request.Method == HttpMethod.Get && path.StartsWith($"/stores/{StoreId}/authorization-models", StringComparison.Ordinal))
        {
            var models = LatestModel is null ? [] : new[] { new { id = LatestModel, schema_version = "1.1" } };
            return FakeHttpServer.Json(new { authorization_models = models });
        }

        if (request.Method == HttpMethod.Post && path == $"/stores/{StoreId}/batch-check")
        {
            var result = new Dictionary<string, object>();
            foreach (var check in request.Body!.Value.GetProperty("checks").EnumerateArray())
            {
                var key = check.GetProperty("tuple_key");
                var tuple = (key.GetProperty("user").GetString()!, key.GetProperty("relation").GetString()!, key.GetProperty("object").GetString()!);
                result[check.GetProperty("correlation_id").GetString()!] = FailingObjects.Contains(tuple.Item3)
                    ? new { error = new { input_error = "validation_error", message = "failed" } }
                    : new { allowed = Tuples.Contains(tuple) };
            }

            return FakeHttpServer.Json(new { result });
        }

        if (request.Method == HttpMethod.Post && path == $"/stores/{StoreId}/list-objects")
        {
            var body = request.Body!.Value;
            var type = body.GetProperty("type").GetString() + ":";
            var user = body.GetProperty("user").GetString();
            var relation = body.GetProperty("relation").GetString();
            var objects = Tuples.Where(t => t.User == user && t.Relation == relation && t.Object.StartsWith(type, StringComparison.Ordinal)).Select(t => t.Object).Order(StringComparer.Ordinal);
            return FakeHttpServer.Json(new { objects });
        }

        return FakeHttpServer.Json("""{"code":"not_found"}""", HttpStatusCode.NotFound);
    }
}

internal static class DecisionText
{
    /// <summary>Normalized text of a decision; values are rendered as JSON so typed and JSON values compare equal.</summary>
    public static string Of(AuthorizationDecision decision) => decision switch
    {
        Permit p => "permit[" + string.Join("; ", p.Constraints.Select(Of)) + "]",
        Deny d => $"deny({d.ReasonCode})[{string.Join(", ", d.DeniedAttributes.Select(a => $"{a.EntityType}.{a.Property}"))}]",
        Indeterminate i => $"indeterminate({i.Error})",
    };

    public static string Of(RowConstraint constraint) => $"{constraint.EntityType}: {Of(constraint.Predicate)}";

    public static string Of(RowPredicate predicate) => predicate switch
    {
        ComparisonPredicate c => $"{c.Property} {c.Operator} [{string.Join(", ", c.Values.Select(v => v is JsonElement e ? e.GetRawText() : JsonSerializer.Serialize(v)))}]",
        AndPredicate a => $"and({string.Join(", ", a.Operands.Select(Of))})",
        OrPredicate o => $"or({string.Join(", ", o.Operands.Select(Of))})",
        NotPredicate n => $"not({Of(n.Operand)})",
    };
}
