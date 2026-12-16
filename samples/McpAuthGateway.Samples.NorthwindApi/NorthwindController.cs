using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using McpAuthGateway.Samples.NorthwindApi.Data;
using McpAuthGateway.Samples.NorthwindApi.Security;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.OData.Extensions;
using Microsoft.AspNetCore.OData.Query;
using Microsoft.AspNetCore.OData.Query.Validator;
using Microsoft.AspNetCore.OData.Routing.Controllers;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.Extensions.Logging;
using Microsoft.OData;

namespace McpAuthGateway.Samples.NorthwindApi;

/// <summary>
/// The four entity sets, read-only and as collections (the gateway reads single entities as filtered collections).
/// Each request: token (401/403) → fields of the query → PDP → rows the caller may see → the caller's query on those rows.
/// </summary>
[Authorize(TokenValidation.Policy)]
public sealed partial class NorthwindController(OpaClient pdp, ILogger<NorthwindController> logger) : ODataController
{
    /// <summary>Small on purpose, so that paging shows up with little data.</summary>
    public const int PageSize = 5;

    private static readonly ODataValidationSettings Validation = new()
    {
        AllowedQueryOptions = AllowedQueryOptions.Select | AllowedQueryOptions.Filter | AllowedQueryOptions.OrderBy | AllowedQueryOptions.Expand
            | AllowedQueryOptions.Top | AllowedQueryOptions.Skip | AllowedQueryOptions.Count | AllowedQueryOptions.SkipToken,
        MaxExpansionDepth = 1,
    };

    private static readonly ODataQuerySettings Settings = new() { EnsureStableOrdering = false };

    [HttpGet("odata/Employees")]
    public Task<IActionResult> Employees(ODataQueryOptions<Employee> options, CancellationToken cancellationToken) =>
        QueryAsync("Employees", options, constraints => Visible(constraints, "Employees", NorthwindData.Employees), cancellationToken);

    [HttpGet("odata/Customers")]
    public Task<IActionResult> Customers(ODataQueryOptions<Customer> options, CancellationToken cancellationToken) =>
        QueryAsync("Customers", options, constraints => Visible(constraints, "Customers", NorthwindData.Customers), cancellationToken);

    [HttpGet("odata/Order_Details")]
    public Task<IActionResult> OrderDetails(ODataQueryOptions<OrderDetail> options, CancellationToken cancellationToken) =>
        QueryAsync("Order_Details", options, constraints => Visible(constraints, "Order_Details", NorthwindData.OrderDetails), cancellationToken);

    [HttpGet("odata/Products")]
    public Task<IActionResult> Products(ODataQueryOptions<Product> options, CancellationToken cancellationToken) =>
        QueryAsync("Products", options, VisibleProducts, cancellationToken);

    /// <summary>Related rows are restricted like direct access, so <c>$expand</c> shows nothing more.</summary>
    private static IEnumerable<Product> VisibleProducts(ILookup<string, JsonElement> constraints)
    {
        var details = Visible(constraints, "Order_Details", NorthwindData.OrderDetails).ToLookup(d => d.ProductID);
        return Visible(constraints, "Products", NorthwindData.Products).Select(p => p with { Order_Details = details[p.ProductID].ToList() });
    }

    private static IEnumerable<T> Visible<T>(ILookup<string, JsonElement> constraints, string entitySet, IReadOnlyList<T> rows)
    {
        var filters = constraints[entitySet].Select(RowFilter.Compile<T>).ToList();
        return rows.Where(row => filters.TrueForAll(f => f(row)));
    }

    private static ObjectResult Error(int status, string code, string message) =>
        new(new ODataError { Code = code, Message = message }) { StatusCode = status };

    private async Task<IActionResult> QueryAsync<T>(string entitySet, ODataQueryOptions<T> options, Func<ILookup<string, JsonElement>, IEnumerable<T>> visibleRows, CancellationToken cancellationToken)
    {
        var caller = TokenValidation.ToCaller(User);
        var roles = string.Join(",", caller.Roles);
        try
        {
            options.Validate(Validation);
            var decision = await pdp.DecideAsync(caller, entitySet, QueryFootprint.Of(entitySet, options), cancellationToken).ConfigureAwait(false);
            if (decision.DenyReason is { } reason)
            {
                LogDenied(caller.Subject, caller.Client, roles, entitySet, reason);
                return Error(StatusCodes.Status403Forbidden, reason, "The caller may not run this query.");
            }

            var rows = visibleRows(decision.Constraints).ToList();
            LogPermitted(caller.Subject, caller.Client, roles, entitySet, rows.Count, decision.Constraints.Contains(entitySet));
            return Page(options, rows);
        }
        catch (ODataException ex)
        {
            return Error(StatusCodes.Status400BadRequest, "invalid_query", ex.Message);
        }
        catch (PdpException ex)
        {
            LogNoDecision(ex, caller.Subject, entitySet);
            return Error(StatusCodes.Status503ServiceUnavailable, "pdp_unavailable", "No authorization decision.");
        }
    }

    /// <summary>
    /// Runs the caller's query on the visible rows. The skip token is a position in the result, so it carries no field values.
    /// </summary>
    private OkObjectResult Page<T>(ODataQueryOptions<T> options, List<T> visible)
    {
        IQueryable query = visible.AsQueryable();
        query = options.Filter?.ApplyTo(query, Settings) ?? query;
        query = options.OrderBy?.ApplyTo(query, Settings) ?? query;
        var matching = query.Cast<T>().ToList();

        var position = 0;
        if (options.SkipToken is { } token && !int.TryParse(token.RawValue, NumberStyles.None, CultureInfo.InvariantCulture, out position))
        {
            throw new ODataException("Invalid $skiptoken.");
        }

        var window = matching.Skip(options.Skip?.Value ?? 0).Take(options.Top?.Value ?? int.MaxValue).ToList();
        var page = window.Skip(position).Take(PageSize).ToList();

        var feature = Request.ODataFeature();
        if (options.Count?.Value == true)
        {
            feature.TotalCount = matching.Count;
        }

        if (page.Count > 0 && position + page.Count < window.Count)
        {
            var next = Request.Query.Where(q => q.Key != "$skiptoken").ToDictionary(q => q.Key, q => (string?)q.Value.ToString(), StringComparer.Ordinal);
            next["$skiptoken"] = (position + page.Count).ToString(CultureInfo.InvariantCulture);
            feature.NextLink = new Uri(QueryHelpers.AddQueryString($"{Request.Scheme}://{Request.Host}{Request.Path}", next));
        }

        // Filter, order and paging are done; what is left is $select and $expand.
        const AllowedQueryOptions done = AllowedQueryOptions.Filter | AllowedQueryOptions.OrderBy | AllowedQueryOptions.Top
            | AllowedQueryOptions.Skip | AllowedQueryOptions.SkipToken | AllowedQueryOptions.Count;
        return Ok(options.ApplyTo(page.AsQueryable(), Settings, done));
    }

    // Never the token or filter values: the log shows who asked through which client and what the service decided.
    [LoggerMessage(LogLevel.Information, "Permitted: user {Subject} via {Client}, roles [{Roles}], {EntitySet}: {Rows} rows visible, row constraint: {Constrained}")]
    private partial void LogPermitted(string subject, string client, string roles, string entitySet, int rows, bool constrained);

    [LoggerMessage(LogLevel.Warning, "Denied: user {Subject} via {Client}, roles [{Roles}], {EntitySet}: {Reason}")]
    private partial void LogDenied(string subject, string client, string roles, string entitySet, string reason);

    [LoggerMessage(LogLevel.Error, "No PDP decision for user {Subject}, {EntitySet}; request refused")]
    private partial void LogNoDecision(Exception exception, string subject, string entitySet);
}
