using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Net.Http;
using System.Text.Json;
using System.Threading.Tasks;
using McpAuthGateway.ApiConnectors.Northwind;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.Logging;
using Microsoft.OData;
using Microsoft.OData.UriParser;

namespace McpAuthGateway.TestKit.OData;

/// <summary>A request as the fake service received it.</summary>
public sealed record FakeODataRequest(string EntitySet, IReadOnlyDictionary<string, string> Options, string? Authorization);

/// <summary>
/// In-process stand-in for the Northwind OData service. Evaluates <c>$filter</c>, <c>$select</c>, <c>$expand</c>
/// (incl. nested <c>$select</c>/<c>$filter</c>), <c>$orderby</c>, <c>$top</c>, <c>$skip</c>, <c>$count</c> and pages with
/// <c>$skiptoken</c>, using the same EDM snapshot as the gateway. Built on Microsoft.OData.Core 9 because
/// Microsoft.AspNetCore.OData has no stable release for it yet.
/// </summary>
public sealed class FakeODataServer : IAsyncDisposable
{
    public const string BaseUrl = "http://northwind.fake/odata/";

    private readonly WebApplication _app;

    public FakeODataServer()
    {
        var builder = WebApplication.CreateSlimBuilder();
        builder.WebHost.UseTestServer();
        builder.Logging.ClearProviders();
        _app = builder.Build();
        _app.MapGet("/odata/{entitySet}", Handle);
        _app.StartAsync().GetAwaiter().GetResult();
    }

    public FakeNorthwindData Data { get; } = FakeNorthwindData.Create();

    /// <summary>Server-driven page size (smaller than <c>$top</c> to exercise paging).</summary>
    public int PageSize { get; set; } = 5;

    /// <summary>
    /// Paging like the public Northwind service (WCF Data Services): the skip token marks a position in the whole
    /// result, and the next link drops <c>$skip</c> and carries only the remaining <c>$top</c>. A client that repeats
    /// its original <c>$skip</c> and <c>$top</c> with the token skips rows or gets too many. By default the token
    /// counts from the start of the original query and the next link repeats <c>$skip</c> and <c>$top</c>.
    /// </summary>
    public bool RemainderPaging { get; set; }

    /// <summary>Misbehaving server: ignores <c>$select</c> and returns every stored field (incl. fields outside the model).</summary>
    public bool IgnoreSelect { get; set; }

    /// <summary>Misbehaving server: ignores <c>$filter</c> (row constraints are then violated).</summary>
    public bool IgnoreFilter { get; set; }

    /// <summary>Absolute next link pointing to this host instead of a relative one.</summary>
    public string? NextLinkBaseOverride { get; set; }

    /// <summary>Protected mode: returns 401 unless this returns true for the request.</summary>
    public Func<HttpRequest, bool>? Authorize { get; set; }

    /// <summary>Outage: every request is answered with this status code (e.g. 503).</summary>
    public int? FailWithStatus { get; set; }

    public ConcurrentQueue<FakeODataRequest> Requests { get; } = new();

    public HttpMessageHandler CreateHandler() => _app.GetTestServer().CreateHandler();

    public HttpClient CreateClient() => new(CreateHandler()) { BaseAddress = new Uri(BaseUrl) };

    public async ValueTask DisposeAsync() => await _app.DisposeAsync().ConfigureAwait(false);

    private IResult Handle(string entitySet, HttpContext context)
    {
        var options = context.Request.Query.ToDictionary(q => q.Key, q => q.Value.ToString(), StringComparer.Ordinal);
        Requests.Enqueue(new FakeODataRequest(entitySet, options, context.Request.Headers.Authorization.FirstOrDefault()));

        if (FailWithStatus is { } status)
        {
            return Results.StatusCode(status);
        }

        if (Authorize is not null && !Authorize(context.Request))
        {
            return Results.Unauthorized();
        }

        if (!Data.Sets.TryGetValue(entitySet, out var rows))
        {
            return Results.NotFound();
        }

        var model = NorthwindModel.Slice.Model;
        var set = NorthwindModel.Slice.EntitySet(entitySet);
        var parser = new ODataQueryOptionParser(model, set.EntityType, set, options.Where(o => o.Key.StartsWith('$')).ToDictionary());
        FilterClause? filter;
        SelectExpandClause? selectExpand;
        OrderByClause? orderBy;
        try
        {
            filter = parser.ParseFilter();
            selectExpand = parser.ParseSelectAndExpand();
            orderBy = parser.ParseOrderBy();
        }
        catch (ODataException ex)
        {
            return Results.BadRequest(new { error = new { message = ex.Message } });
        }

        IEnumerable<FakeRow> result = rows;
        if (filter is not null && !IgnoreFilter)
        {
            result = result.Where(r => FakeFilterEvaluator.Evaluate(filter.Expression, r) is true);
        }

        result = Order(result, orderBy);
        var matching = result.ToList();
        if (RemainderPaging)
        {
            return RemainderPage(entitySet, options, parser, matching, selectExpand);
        }

        var window = matching.Skip((int)(parser.ParseSkip() ?? 0)).ToList();
        var top = parser.ParseTop();
        if (top is { } limit)
        {
            window = window.Take((int)limit).ToList();
        }

        var offset = int.TryParse(parser.ParseSkipToken(), NumberStyles.Integer, CultureInfo.InvariantCulture, out var token) ? token : 0;
        var page = window.Skip(offset).Take(PageSize).ToList();

        var body = new Dictionary<string, object?> { ["@odata.context"] = $"{BaseUrl}$metadata#{entitySet}" };
        if (parser.ParseCount() == true)
        {
            body["@odata.count"] = matching.Count;
        }

        body["value"] = page.Select(r => Project(entitySet, r, selectExpand)).ToList();
        if (offset + page.Count < window.Count)
        {
            var query = string.Join("&", options.Where(o => o.Key != "$skiptoken").Select(o => $"{o.Key}={Uri.EscapeDataString(o.Value)}"));
            body["@odata.nextLink"] = $"{NextLinkBaseOverride}{entitySet}?{query}&$skiptoken={offset + page.Count}";
        }

        return Results.Json(body, new JsonSerializerOptions { DefaultIgnoreCondition = System.Text.Json.Serialization.JsonIgnoreCondition.Never });
    }

    private IResult RemainderPage(string entitySet, Dictionary<string, string> options, ODataQueryOptionParser parser, List<FakeRow> matching, SelectExpandClause? selectExpand)
    {
        // Token = absolute position after the last row of the previous page; $skip still applies on top of it.
        var position = int.TryParse(parser.ParseSkipToken(), NumberStyles.Integer, CultureInfo.InvariantCulture, out var token) ? token : 0;
        var start = position + (int)(parser.ParseSkip() ?? 0);
        var limit = (int?)parser.ParseTop() ?? int.MaxValue;
        var page = matching.Skip(start).Take(Math.Min(PageSize, limit)).ToList();

        var body = new Dictionary<string, object?> { ["@odata.context"] = $"{BaseUrl}$metadata#{entitySet}" };
        if (parser.ParseCount() == true)
        {
            body["@odata.count"] = matching.Count;
        }

        body["value"] = page.Select(r => Project(entitySet, r, selectExpand)).ToList();
        if (page.Count < limit && start + page.Count < matching.Count)
        {
            var next = options.Where(o => o.Key is not ("$skiptoken" or "$skip" or "$top"))
                .Select(o => $"{o.Key}={Uri.EscapeDataString(o.Value)}")
                .ToList();
            if (limit != int.MaxValue)
            {
                next.Add(FormattableString.Invariant($"$top={limit - page.Count}"));
            }

            body["@odata.nextLink"] = $"{NextLinkBaseOverride}{entitySet}?{string.Join("&", next)}&$skiptoken={start + page.Count}";
        }

        return Results.Json(body, new JsonSerializerOptions { DefaultIgnoreCondition = System.Text.Json.Serialization.JsonIgnoreCondition.Never });
    }

    private static IEnumerable<FakeRow> Order(IEnumerable<FakeRow> rows, OrderByClause? orderBy)
    {
        IOrderedEnumerable<FakeRow>? ordered = null;
        for (var clause = orderBy; clause is not null; clause = clause.ThenBy)
        {
            var current = clause;
            object? Key(FakeRow r) => FakeFilterEvaluator.Evaluate(current.Expression, r);
            var descending = current.Direction == OrderByDirection.Descending;
            ordered = ordered is null
                ? descending ? rows.OrderByDescending(Key, FakeFilterEvaluator.Comparer) : rows.OrderBy(Key, FakeFilterEvaluator.Comparer)
                : descending ? ordered.ThenByDescending(Key, FakeFilterEvaluator.Comparer) : ordered.ThenBy(Key, FakeFilterEvaluator.Comparer);
        }

        return ordered ?? rows;
    }

    private Dictionary<string, object?> Project(string entitySet, FakeRow row, SelectExpandClause? clause)
    {
        var result = new Dictionary<string, object?>(StringComparer.Ordinal) { ["@odata.etag"] = "W/\"1\"" };
        var selected = clause?.SelectedItems.OfType<PathSelectItem>().Select(p => p.SelectedPath.FirstSegment.Identifier).ToList() ?? [];
        foreach (var (key, value) in row)
        {
            if (IgnoreSelect || selected.Count == 0 || selected.Contains(key))
            {
                result[key] = value;
            }
        }

        foreach (var expand in clause?.SelectedItems.OfType<ExpandedNavigationSelectItem>() ?? [])
        {
            var navigation = expand.PathToNavigationProperty.FirstSegment.Identifier;
            var target = expand.NavigationSource.Name;
            var related = Data.Related(entitySet, row, navigation);
            if (expand.FilterOption is { } nestedFilter && !IgnoreFilter)
            {
                related = related.Where(r => FakeFilterEvaluator.Evaluate(nestedFilter.Expression, r) is true);
            }

            var items = related.Select(r => Project(target, r, expand.SelectAndExpand)).ToList();
            result[navigation] = navigation == "Product" ? items.FirstOrDefault() : items;
        }

        return result;
    }
}
